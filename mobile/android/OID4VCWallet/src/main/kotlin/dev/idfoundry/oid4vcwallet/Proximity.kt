package dev.idfoundry.oid4vcwallet

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.cancel
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.isActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.KSerializer
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.encodeToJsonElement
import java.io.ByteArrayInputStream
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.time.Instant
import java.util.Base64
import java.util.UUID
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds
import kotlin.time.TimeSource
import dev.idfoundry.oid4vcwallet.gomobile.mobile.Mobile
import dev.idfoundry.oid4vcwallet.gomobile.mobile.ProximityPresentation as MobileProximityPresentation
import dev.idfoundry.oid4vcwallet.gomobile.mobile.ProximityReader as MobileProximityReader
import dev.idfoundry.oid4vcwallet.gomobile.mobile.ProximityReaderSession as MobileProximityReaderSession

/**
 * How long an in-person session waits (ISO/IEC 18013-5 recommends at
 * least 30 seconds from engagement to the request, §8.2.3, and 300
 * seconds of inactivity before ending a session, §9.1.1.4).
 */
public data class ProximityTimeouts(
    /**
     * For the other device to connect, after the QR code is shown or
     * scanned. A reader in mdoc peripheral server mode connects to
     * whichever device advertises the holder's service, so within this it
     * also passes over devices whose answers aren't the holder's and sends
     * its request to the next: a bare "declined", which isn't
     * authenticated, is reported once no other device advertises the
     * holder's service for 5 seconds, or this ends.
     */
    val connect: Duration = 60.seconds,
    /**
     * For the reader's request, once connected. As the holder's GATT
     * server, connected is when any device first starts a session (State
     * 0x01), not necessarily the reader: the reader's whole window may be
     * this, not [connect] and this.
     */
    val request: Duration = 30.seconds,
    /** For the holder to decide, or the holder's answer to arrive. */
    val idle: Duration = 300.seconds,
)

/** An in-person session failed over Bluetooth, rather than in the protocol ([WalletException]). */
public class ProximityException internal constructor(
    /** Why the session failed. */
    public val reason: Reason,
    message: String,
    cause: Throwable? = null,
) : Exception(message, cause) {
    /** Why a session failed. */
    public enum class Reason {
        /** Bluetooth is off, or the device can't do BLE advertising or scanning. */
        BluetoothUnavailable,

        /** The app lacks a permission [ProximityPermissions] lists. */
        PermissionMissing,

        /** A [ProximityTimeouts] timeout passed. */
        TimedOut,

        /** The connection was lost, or the other device broke the transport's rules. */
        ConnectionLost,
    }

    /** Detail for logs. */
    override val message: String get() = super.message ?: ""

    /** A sentence fit to show the holder. */
    public val description: String
        get() = when (reason) {
            Reason.BluetoothUnavailable -> "Turn on Bluetooth and try again."
            Reason.PermissionMissing -> "Allow the app to find and connect to nearby devices."
            Reason.TimedOut -> "The other device didn't respond in time."
            Reason.ConnectionLost -> "The connection to the other device was lost."
        }
}

/** The runtime permissions an in-person session needs, for the app to request. */
public object ProximityPermissions {
    /** The holder's, in the default modes (both): [holder] of every [ProximityBLEMode]. */
    public val holder: List<String>
        get() = holder(ProximityBLEMode.entries.toSet())

    /**
     * The holder's in [modes]: advertising and accepting a connection in
     * peripheral server mode, scanning and connecting in central client
     * mode.
     */
    public fun holder(modes: Set<ProximityBLEMode>): List<String> =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            buildList {
                if (ProximityBLEMode.CENTRAL_CLIENT in modes) add(Manifest.permission.BLUETOOTH_SCAN)
                add(Manifest.permission.BLUETOOTH_CONNECT)
                if (ProximityBLEMode.PERIPHERAL_SERVER in modes) add(Manifest.permission.BLUETOOTH_ADVERTISE)
            }
        } else if (ProximityBLEMode.CENTRAL_CLIENT in modes) {
            // Android 11 delivers BLE scan results only with location.
            listOf(Manifest.permission.ACCESS_FINE_LOCATION)
        } else {
            emptyList()
        }

    /** The reader's: scanning and connecting, and advertising for a holder in central client mode. */
    public val reader: List<String>
        get() = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            listOf(Manifest.permission.BLUETOOTH_SCAN, Manifest.permission.BLUETOOTH_CONNECT, Manifest.permission.BLUETOOTH_ADVERTISE)
        } else {
            // Android 11 delivers BLE scan results only with location.
            listOf(Manifest.permission.ACCESS_FINE_LOCATION)
        }

    /** Those of [permissions] the app hasn't been granted. */
    public fun missing(context: Context, permissions: List<String>): List<String> =
        permissions.filter { context.checkSelfPermission(it) != PackageManager.PERMISSION_GRANTED }

    internal fun require(context: Context, permissions: List<String>) {
        val missing = missing(context, permissions)
        if (missing.isNotEmpty()) {
            throw ProximityException(ProximityException.Reason.PermissionMissing, "missing ${missing.joinToString()}")
        }
    }
}

/**
 * The BLE roles a holder offers in its QR code (ISO/IEC 18013-5
 * §8.3.3.1.1); the reader picks one, central client mode when offered
 * both.
 */
public enum class ProximityBLEMode(internal val rawValue: String) {
    /** The holder advertises and is the GATT server; the reader connects. */
    PERIPHERAL_SERVER("peripheral_server"),

    /** The reader advertises and is the GATT server; the holder scans and connects. */
    CENTRAL_CLIENT("central_client"),
}

/** Who sent a request, as the holder sees it. */
public data class ProximityReaderIdentity(
    /** Whether the request was signed, and by a reader the wallet recognizes. */
    public val status: Status,
    /**
     * The reader's name, from a certificate that chains to
     * [WalletConfiguration.VerifierTrust.mdocReaderRoots]: set only when [status] is
     * [Status.Trusted].
     */
    public val name: String,
    /** The certificate chain the request carried, leaf first. */
    public val chain: List<X509Certificate>,
    /** Why [status] isn't [Status.Trusted], for logs. */
    public val error: String?,
    /**
     * The name an untrusted request's certificate gives itself:
     * anyone can claim any name, so never show it as the reader's. "" when
     * the reader is trusted or didn't sign.
     */
    public val claimedName: String = "",
    /**
     * `certificate_revoked` or `no_current_crl` (`Mobile.DetailCertificateRevoked`,
     * `Mobile.DetailNoCurrentCRL`) when [error] is the reader certificate's revocation check,
     * null otherwise. From OID4VCWallet 0.27.0.
     */
    public val errorDetail: String? = null,
) {
    /** How far a request's reader authentication goes. */
    public enum class Status {
        /** Signed by a certificate that chains to [WalletConfiguration.VerifierTrust.mdocReaderRoots]. */
        Trusted,

        /** Signed, by a certificate that doesn't chain to them: its name is unproven. */
        Untrusted,

        /** Not signed: anyone who scanned the QR code could have asked. */
        Unauthenticated,

        /**
         * A signature that doesn't verify for this session: possibly replayed, or on a
         * request changed since it was signed. Such a request is never shown: it ends
         * the session, as a reader [WalletConfiguration.VerifierTrust.requireTrustedMdocReader]
         * refuses does.
         */
        Invalid,
    }
}

/**
 * The holder's side of an ISO/IEC 18013-5 in-person presentation over
 * BLE: show [qrCode], and the reader that scans it connects, or
 * advertises for the holder to connect, in one of the
 * [ProximityBLEMode]s the session offers. Follow [state]: on [State.RequestReceived],
 * ask the holder, then [respond] or [decline]. [cancel] ends it at any
 * point. One request per session.
 */
public class ProximityPresentation internal constructor(
    private val handle: MobileProximityPresentation,
    transportFor: (HolderEngagement) -> ProximityTransport,
    private val timeouts: ProximityTimeouts,
) {
    /** Where the session is: follow [state]. */
    public sealed interface State {
        /** Showing the QR code, advertising or scanning, waiting for a reader. */
        public data object WaitingForReader : State

        /** A reader connected; its request is on its way. */
        public data object Connected : State

        /**
         * The reader's request, for the holder's consent.
         *
         * @property request The reader's request.
         */
        public data class RequestReceived(val request: Request) : State

        /** Answering: the holder key is signing, or the response is being sent. */
        public data object Responding : State

        /**
         * The response was sent. [linkable]: the selected copy could be linked to one shown to another Verifier.
         *
         * @property linkable Whether the selected copy could be linked to one shown to another Verifier.
         */
        public data class Presented(val linkable: Boolean) : State

        /** The holder declined: nothing was disclosed. */
        public data object Declined : State

        /** The reader ended the session first. */
        public data object ReaderEnded : State

        /**
         * [cancel] was called, the app is gone, or the caller of [respond]
         * was cancelled while the response was being sent.
         */
        public data object Cancelled : State

        /**
         * The session failed: [error] is a [ProximityException] or [WalletException].
         *
         * @property error A [ProximityException] or a [WalletException].
         */
        public data class Failed(val error: Exception) : State

        /** Whether the session is over. */
        public val isFinal: Boolean
            get() = this is Presented || this is Declined || this is ReaderEnded || this is Cancelled || this is Failed
    }

    /**
     * The reader's request.
     *
     * Adding [requestInfo] changed this class's constructor and generated methods: code
     * compiled against an earlier release must be rebuilt, though calls passing only
     * [reader] and [documents] still compile.
     */
    public data class Request(
        /** Who sent the request. */
        val reader: ProximityReaderIdentity,
        /** The requested documents, in the request's order, each with the held mdocs of its doctype. */
        val documents: List<MdocPresentation.Document>,
        /**
         * The request's use cases and purpose hints (ISO/IEC 18013-5 second edition), or
         * null when the reader sent none — a first-edition reader, say — or this library's
         * Go side predates them. [RequestInfo.signed] says whether a verified whole-request
         * signature covers it; [reader] says whether that signer is trusted. Neither shows
         * that a purpose is true, or that the reader may ask for it.
         */
        val requestInfo: RequestInfo? = null,
    )

    /**
     * A request's second-edition information, as the reader sent it.
     *
     * @property useCases The use cases, in the request's order.
     * @property signed Whether a verified whole-request signature (readerAuthAll) covers this
     *   information, every signature the request carries having verified. It isn't reader
     *   trust: see [Request.reader].
     */
    @Serializable
    public data class RequestInfo @JvmOverloads constructor(
        @SerialName("use_cases") val useCases: List<UseCase>,
        val signed: Boolean,
        /** Whether a trusted reader signed the whole request and its information. */
        @SerialName("signed_by_trusted_reader") val signedByTrustedReader: Boolean = false,
    )

    /**
     * One use case of a request.
     *
     * @property mandatory The use case's mandatory flag, as the reader sent it; what it obliges
     *   the holder to is the app's decision.
     * @property documentSets The use case's document sets: each lists indices into
     *   [Request.documents], in order, repeats kept.
     * @property purposeHints Purpose codes by controller ID, as the reader sent them: neither
     *   translated nor checked against what the reader's certificate allows.
     */
    @Serializable
    public data class UseCase(
        val mandatory: Boolean,
        @SerialName("document_sets") val documentSets: List<List<Int>>,
        @SerialName("purpose_hints") val purposeHints: Map<String, Int>,
    )

    /**
     * A document request's information (ISO/IEC 18013-5 second edition draft, §10.2.4), as
     * the reader sent it: alternatives for its requested elements, and the issuers it
     * accepts. Nothing in it is enforced. An answer still discloses only the document's
     * [MdocPresentation.Document.elements], so an app can show an alternative but can't
     * answer with it in place of the element it stands for.
     *
     * @property alternativeDataElements Alternatives for some of the document's requested
     *   elements, in the request's order.
     * @property issuerIdentifiers The issuers the reader accepts for the document, each the
     *   KeyIdentifier of an AuthorityKeyIdentifier; empty when it accepts any. They aren't
     *   matched against the held mdocs: [MdocPresentation.Document.credentials] lists every
     *   one of the doctype. Compared by content.
     */
    @Serializable
    public data class DocumentRequestInfo(
        @SerialName("alternative_data_elements") val alternativeDataElements: List<AlternativeDataElements>,
        @SerialName("issuer_identifiers") val issuerIdentifiers: List<@Serializable(Base64Serializer::class) ByteArray>,
    ) {
        /** Whether [other] holds the same alternatives and issuer identifiers, compared by content. */
        override fun equals(other: Any?): Boolean =
            other is DocumentRequestInfo && alternativeDataElements == other.alternativeDataElements &&
                issuerIdentifiers.size == other.issuerIdentifiers.size &&
                issuerIdentifiers.indices.all { issuerIdentifiers[it].contentEquals(other.issuerIdentifiers[it]) }

        /** A hash consistent with [equals]. */
        override fun hashCode(): Int =
            31 * alternativeDataElements.hashCode() + issuerIdentifiers.fold(0) { h, id -> 31 * h + id.contentHashCode() }
    }

    /**
     * The elements a reader accepts in place of one it requested.
     *
     * @property requestedElement The requested element: always one of the document's elements.
     * @property alternativeElementSets The alternatives, most preferred first: each a set of
     *   elements that stand in for [requestedElement] together. They need not be among the
     *   document's elements.
     */
    @Serializable
    public data class AlternativeDataElements(
        @SerialName("requested_element") val requestedElement: ElementReference,
        @SerialName("alternative_element_sets") val alternativeElementSets: List<List<ElementReference>>,
    )

    /**
     * A data element, by namespace and identifier.
     *
     * @property namespace Its namespace.
     * @property identifier Its identifier in the namespace.
     */
    @Serializable
    public data class ElementReference(val namespace: String, val identifier: String)

    private val engagement: EngagementJSON = decode(handle.engagement())

    /** The QR code to show: "mdoc:" and the device engagement. */
    public val qrCode: String = engagement.qrCode

    private val _state = MutableStateFlow<State>(State.WaitingForReader)
    /**
     * The session's state: [State.WaitingForReader] first, until one of the final states
     * ([State.isFinal]).
     */
    public val state: StateFlow<State> = _state.asStateFlow()

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val transport = transportFor(engagement.toHolderEngagement())
    private val closed = CompletableDeferred<Unit>()
    private val runner = scope.launch(start = CoroutineStart.LAZY) { run() }

    /**
     * Whether the reader sent a message, or disconnected, while the
     * response was being built or sent. The reader can send nothing but
     * a termination then, and Go, busy with respond, classifies the
     * message only afterwards, as "session closed": its arrival is what
     * tells. [respond] reports it, as it does the transport's failures.
     * The tests read it, to let a response go only once it is set.
     */
    @Volatile internal var readerEndedWhileResponding = false
        private set

    init {
        runner.start()
    }

    /** Waits until this presentation's tasks and radio resources have closed. */
    public suspend fun awaitClosed(): Unit = closed.await()

    internal fun currentHolderEngagement(): HolderEngagement = decode<EngagementJSON>(handle.engagement()).toHolderEngagement()

    private suspend fun run() {
        try {
            within(timeouts.connect, "no reader connected") { transport.connect() }
            advance(State.WaitingForReader, State.Connected)
            val event = within(timeouts.request, "the reader sent no request") { firstEvent() }
            // An "ended" event has finished the session; any other ("none")
            // carried no request, so nothing would ever end it.
            if (event != "request") {
                if (event != "ended") {
                    sendTermination()
                    finish(State.Failed(WalletException.from(Exception("[protocol] the reader's first message carried no request"))))
                }
                return
            }
            val request = decodeProximityRequest(handle.request())
            if (!advance(State.Connected, State.RequestReceived(request))) return
            awaitDecision()
        } catch (e: CancellationException) {
            throw e
        } catch (e: ProximityTransportException) {
            if (_state.value is State.Responding) {
                // respond reports it.
                if (e.peerEnded) readerEndedWhileResponding = true
                return
            }
            finish(if (e.peerEnded) State.ReaderEnded else State.Failed(transportFailure(e)))
        } catch (e: ProximityException) {
            sendTermination()
            finish(State.Failed(e))
        } catch (e: WalletException) {
            finish(State.Failed(e))
        } catch (e: Exception) {
            finish(State.Failed(WalletException(WalletException.Code.internal, null, e.toString())))
        }
    }

    /**
     * Until the session is over: the holder decides; meanwhile the
     * reader can only end the session. Responding can take a while (a
     * biometric prompt): the idle timeout runs only while the request
     * waits. [run] handles what it throws.
     */
    private suspend fun awaitDecision() {
        while (!_state.value.isFinal) {
            val next = withTimeoutOrNull(timeouts.idle) { transport.receive() }
            if (next != null) {
                if (_state.value is State.Responding) readerEndedWhileResponding = true
                handleMessage(next)
            } else if (_state.value is State.RequestReceived) {
                sendTermination()
                finish(State.Failed(ProximityException(ProximityException.Reason.TimedOut, "the holder didn't decide in time")))
            }
        }
    }

    /**
     * The event for the first message Go accepts. Any device in range
     * can write to a GATT server first: one whose message Go rejects (it
     * never saw the QR code) is dropped, and the next first message, from
     * any device, is handed to Go.
     */
    private suspend fun firstEvent(): String {
        while (true) {
            val event = handleMessage(transport.receive()).event
            if (event != "rejected") return event
            transport.reject()
        }
    }

    /**
     * Hands [message] to Go, sends its reply, and ends the session on an
     * "ended" event. Any event but "rejected" commits the transport to
     * the device that sent [message].
     */
    private suspend fun handleMessage(message: ByteArray): EventJSON {
        val event = decode<EventJSON>(OID4VC.cancellable { op -> handle.handleMessage(op, message) })
        if (event.event == "rejected") return event
        transport.commit()
        event.send?.let { transport.send(it) }
        if (event.event == "ended") {
            // respond reports it (readerEndedWhileResponding).
            if (_state.value is State.Responding) return event
            finish(
                when (event.reason) {
                    "reader_ended" -> State.ReaderEnded
                    else -> State.Failed(WalletException.from(Exception(event.error ?: "[protocol] the session failed")))
                },
            )
        }
        return event
    }

    /**
     * Presents the held mdoc [credentialID] for document number
     * [document], disclosing exactly [elements], each one it requested,
     * and sends the response, which ends the session. The holder key
     * signs now, so a key store requiring the holder prompts. It returns
     * whether the selected copy could be linked to one shown to another Verifier. On a
     * [WalletException] nothing was sent and the request stands: try
     * again, or [decline]. It is [respond] with one answer.
     */
    public suspend fun respond(document: Int, credentialID: String, elements: List<MdocPresentation.Element>): Boolean =
        respond(listOf(MdocPresentation.Answer(document, credentialID, elements))).linkable

    /**
     * What [respond] presented.
     *
     * @property linkable Whether any presented copy could be linked to one shown to another Verifier.
     * @property linkableCredentials The credentials presented with such a copy, by ID.
     */
    public data class Responded(val linkable: Boolean, val linkableCredentials: List<String>)

    /**
     * Presents several of the request's documents in one response, each
     * of [answers] as the one-document [respond] presents one, and sends
     * it, which ends the session. A document left out isn't in the
     * response: the reader may ask for more than the holder shares. No
     * document may be answered twice, nor one credential answer two.
     *
     * Each holder key signs now, in the request's order, so each key
     * store requiring the holder prompts in turn: on Android one
     * prompt per key (see [AndroidKeystoreKeyStore.Options.holderAuthenticationTimeout]).
     * On a [WalletException] — one prompt cancelled, say — nothing was
     * sent, the keys after it weren't asked, and the request stands:
     * try again, or [decline].
     *
     * It never leaves the session in [State.Responding]:
     * - Returning: the response was sent, and the state is [State.Presented].
     * - A [WalletException], or the caller's cancellation, before
     *   the response was built: the state is [State.RequestReceived]
     *   again. Cancelled once it was built, though not sent, the state
     *   is [State.Cancelled]: the response can't be built again.
     * - A [ProximityException]: the response couldn't be delivered, and
     *   the state is [State.Failed] with it.
     * - A [ProximityException] with [ProximityException.Reason.ConnectionLost]
     *   because the reader ended the session, or disconnected, while
     *   the response was being built: nothing was sent, and the state is
     *   [State.ReaderEnded]. The caller's cancellation at that point
     *   leaves [State.ReaderEnded] too.
     * - The caller's cancellation while the response was being sent: the
     *   reader may hold part of it, so the state is [State.Cancelled]. A
     *   cancellation from inside the transport, the caller still active,
     *   is a [ProximityException] instead, as above.
     * - A [WalletException] with [WalletException.Code.internal] from
     *   sending: the state is [State.Failed] with it.
     *
     * After [cancel], the state is [State.Cancelled] whatever it throws.
     */
    public suspend fun respond(answers: List<MdocPresentation.Answer>): Responded {
        val request = _state.value as? State.RequestReceived
            ?: throw WalletException(WalletException.Code.wrongStep, null, "no request to answer")
        if (!_state.compareAndSet(request, State.Responding)) throw WalletException(WalletException.Code.wrongStep, null, "no request to answer")
        val answersJSON = MdocPresentation.answersJSON(answers)
        // Whether Go's respond returned a response: its session has ended
        // then, and the copies count as seen. cancellable returns only
        // once the call has, so this is settled whatever it throws.
        val returned = AtomicBoolean()
        val answer = try {
            decode<RespondedJSON>(OID4VC.cancellable { op -> handle.respondDocuments(op, answersJSON).also { returned.set(true) } })
        } catch (e: Exception) {
            if (returned.get()) {
                // Go's session is over, so the request can't stand, though
                // nothing was sent. The caller was cancelled as Go's
                // respond returned (await reports the cancellation even
                // though the call completed), or its answer didn't decode.
                if (e is CancellationException) {
                    finish(State.Cancelled)
                    throw e
                }
                val error = WalletException(WalletException.Code.internal, null, e.toString())
                finish(State.Failed(error))
                throw error
            }
            // Nothing was sent: the reader ended the session meanwhile
            // (Go's respond found its session over), a refusal of Go's, or
            // the caller's own cancellation before Go's respond returned.
            if (readerEndedWhileResponding) {
                finish(State.ReaderEnded)
                if (e is CancellationException) throw e
                throw ProximityException(ProximityException.Reason.ConnectionLost, "the reader ended the session", e)
            }
            // The request stands.
            _state.compareAndSet(State.Responding, request)
            throw e
        }
        // Cancelled once Go's respond had returned (cancelled before, it
        // gives nothing to send): the response stays here.
        if (ending != null) throw WalletException(WalletException.Code.cancelled, null, "the session was cancelled")
        // The reader ended the session while the response was being
        // built: it isn't sent. Go's session is over, so the request
        // can't stand.
        if (readerEndedWhileResponding) {
            finish(State.ReaderEnded)
            throw ProximityException(ProximityException.Reason.ConnectionLost, "the reader ended the session before the response was sent")
        }
        sendResponse(answer.send)
        finish(State.Presented(answer.linkable), letReaderEnd = true)
        return Responded(answer.linkable, answer.linkableCredentials)
    }

    /**
     * Sends [respond]'s built response [message]; on a failure, moves
     * to the final state [respond] describes and throws.
     */
    private suspend fun sendResponse(message: ByteArray) {
        try {
            transport.send(message)
        } catch (e: ProximityTransportException) {
            // A reader that ended the session while the response was
            // being built has gone: as before sending.
            if (e.peerEnded && readerEndedWhileResponding) {
                finish(State.ReaderEnded)
                throw ProximityException(ProximityException.Reason.ConnectionLost, "the reader ended the session before the response was sent", e)
            }
            val error = transportFailure(e)
            finish(State.Failed(error))
            throw error
        } catch (e: CancellationException) {
            if (currentCoroutineContext().isActive) {
                // Not the caller's: a cancellation from inside the
                // transport, a timeout of its own say. The response may be
                // partly sent, and the caller wasn't cancelled.
                val reason = if (e is TimeoutCancellationException) ProximityException.Reason.TimedOut else ProximityException.Reason.ConnectionLost
                val error = ProximityException(reason, "sending the response: ${e.message}", e)
                finish(State.Failed(error))
                throw error
            }
            // The caller's own cancellation, mid-send: the reader may hold
            // part of the response, so it can't be sent again.
            finish(State.Cancelled)
            throw e
        } catch (e: Exception) {
            val error = WalletException(WalletException.Code.internal, null, e.toString())
            finish(State.Failed(error))
            throw error
        }
    }

    /**
     * Declines the request, or ends the session before one: the reader is
     * told, and nothing is disclosed. The state is final at once; the
     * transport stays open until the reader disconnects or a few seconds
     * pass, as after a response, so the termination reaches it rather
     * than being dropped with the link (the reader would then report a
     * lost connection, not a decline).
     */
    public suspend fun decline() {
        if (_state.value.isFinal || _state.value is State.Responding) return
        ending = State.Declined
        finish(State.Declined, letReaderEnd = sendTermination())
    }

    /** Ends the session now, from any state. */
    public fun cancel() {
        if (_state.value.isFinal) return
        ending = State.Cancelled
        scope.launch {
            withTimeoutOrNull(TERMINATION_TIMEOUT) { sendTermination() }
            finish(State.Cancelled)
        }
    }

    /** Sends status 20, if a reader is connected. */
    /** Sends the session termination, once a reader is connected, and reports whether it was sent. */
    private suspend fun sendTermination(): Boolean {
        val message = decode<SendJSON>(handle.terminate()).send
        if (_state.value is State.WaitingForReader) return false
        return runCatching { transport.send(message) }.isSuccess
    }

    private fun advance(from: State, to: State): Boolean = _state.compareAndSet(from, to)

    /**
     * How the holder chose to end the session, once they did: the reader
     * disconnecting on the termination sent then doesn't end it as
     * anything else.
     */
    @Volatile
    private var ending: State? = null

    /**
     * Moves to [final] unless the session is over already, then closes
     * the transport: at once, or with [letReaderEnd] after the reader
     * disconnects or a few seconds pass, so the last message reaches it.
     */
    private fun finish(final: State, letReaderEnd: Boolean = false) {
        if (ending.let { it != null && it != final }) return
        while (true) {
            val current = _state.value
            if (current.isFinal) return
            if (_state.compareAndSet(current, final)) break
        }
        scope.launch { shutDown(letReaderEnd) }
    }

    /** Stops the session's work and closes the transport, as [finish] describes. */
    private suspend fun shutDown(letReaderEnd: Boolean) {
        if (letReaderEnd) {
            // Until the reader disconnects or ends: receive throws then.
            withTimeoutOrNull(LINGER) { runCatching { while (true) transport.receive() } }
        }
        try {
            withTimeout(5.seconds) { runner.cancelAndJoin() }
            transport.close()
            closed.complete(Unit)
        } catch (e: Exception) {
            runCatching { transport.close() }
            closed.completeExceptionally(e)
        } finally {
            scope.cancel()
        }
    }

    private suspend fun <T> within(timeout: Duration, what: String, body: suspend () -> T): T =
        try {
            withTimeout(timeout) { body() }
        } catch (e: TimeoutCancellationException) {
            throw ProximityException(ProximityException.Reason.TimedOut, what, e)
        }

    @Serializable
    private data class EngagementJSON(
        @SerialName("qr_code") val qrCode: String,
        @SerialName("ble_modes") val bleModes: List<BLEModeJSON>,
        val ident: String = "",
    ) {
        fun toHolderEngagement(): HolderEngagement {
            val modes = bleModes.map { m ->
                (ProximityBLEMode.entries.firstOrNull { it.rawValue == m.mode } ?: throw WalletException(WalletException.Code.internal, null, "unknown BLE mode ${m.mode}")) to
                    UUID.fromString(m.serviceUUID)
            }
            val decoded = if (ident.isEmpty()) null else runCatching { Base64.getDecoder().decode(ident) }.getOrNull()
            // Central client mode checks the reader's Ident (§8.3.3.1.1.4):
            // without one, any device advertising the service would do.
            if (modes.any { it.first == ProximityBLEMode.CENTRAL_CLIENT } && decoded?.size != 16) {
                throw WalletException(WalletException.Code.internal, null, "central client mode without the reader's Ident")
            }
            return HolderEngagement(modes, decoded)
        }
    }

    @Serializable
    private data class BLEModeJSON(val mode: String, @SerialName("service_uuid") val serviceUUID: String)

    /** Request()'s JSON. request_info defaults to null for a Go side that predates it. */
    @Serializable
    internal data class RequestJSON(
        val reader: ReaderJSON,
        val documents: List<MdocPresentation.Document> = emptyList(),
        @SerialName("request_info") val requestInfo: RequestInfo? = null,
    ) {
        fun toRequest(): Request = Request(reader.toIdentity(), documents, requestInfo)
    }

    @Serializable
    private data class RespondedJSON(
        @Serializable(Base64Serializer::class) val send: ByteArray,
        val linkable: Boolean = false,
        @SerialName("linkable_credentials") val linkableCredentials: List<String> = emptyList(),
    )

    private companion object {
        val LINGER = 5.seconds
        val TERMINATION_TIMEOUT = 2.seconds
    }
}

/** The modes a holder's session offers, each with its service UUID, and the Ident a central client checks. */
internal class HolderEngagement(val modes: List<Pair<ProximityBLEMode, UUID>>, val ident: ByteArray?) {
    /** The BLE transports for these modes: one, or [EitherTransport] over both. */
    fun transport(context: Context): ProximityTransport {
        val transports = modes.map { (mode, uuid) ->
            when (mode) {
                ProximityBLEMode.PERIPHERAL_SERVER -> GattServerTransport(context, uuid, GattCharacteristics.peripheralServer)
                ProximityBLEMode.CENTRAL_CLIENT -> GattClientTransport(context, uuid, GattCharacteristics.centralClient, ident)
            }
        }
        return transports.singleOrNull() ?: EitherTransport(transports)
    }
}

/**
 * Decodes the Go side's Request() JSON into the request snapshot: the one decoding path for
 * the session and for tests.
 */
internal fun decodeProximityRequest(text: String): ProximityPresentation.Request =
    decode<ProximityPresentation.RequestJSON>(text).toRequest()

/** A transport failure as the app sees it. */
internal fun transportFailure(e: ProximityTransportException): ProximityException {
    val reason = if (e.bluetoothUnavailable) ProximityException.Reason.BluetoothUnavailable else ProximityException.Reason.ConnectionLost
    return ProximityException(reason, e.message ?: "", e)
}

@Serializable
internal data class ReaderJSON(
    val status: String,
    val name: String = "",
    @SerialName("claimed_name") val claimedName: String = "",
    val chain: List<String> = emptyList(),
    val error: String? = null,
    @SerialName("error_detail") val errorDetail: String? = null,
) {
    fun toIdentity(): ProximityReaderIdentity {
        val factory = CertificateFactory.getInstance("X.509")
        val certs = chain.mapNotNull { der ->
            runCatching { factory.generateCertificate(ByteArrayInputStream(Base64.getDecoder().decode(der))) as X509Certificate }.getOrNull()
        }
        val identityStatus = when (status) {
            "trusted" -> ProximityReaderIdentity.Status.Trusted
            "untrusted" -> ProximityReaderIdentity.Status.Untrusted
            "invalid" -> ProximityReaderIdentity.Status.Invalid
            else -> ProximityReaderIdentity.Status.Unauthenticated
        }
        return ProximityReaderIdentity(identityStatus, name, certs, error, claimedName, errorDetail)
    }
}

@Serializable
internal data class EventJSON(
    val event: String,
    @Serializable(Base64Serializer::class) val send: ByteArray? = null,
    val reason: String? = null,
    val error: String? = null,
)

@Serializable
internal data class SendJSON(@Serializable(Base64Serializer::class) val send: ByteArray)

/**
 * A [ProximityReader]'s configuration, its options grouped by what
 * they're for. It serializes to the flat JSON object
 * `NewProximityReader` reads (ABI.md), with the same keys as before the
 * options were grouped.
 */
@Serializable(with = ProximityReaderConfigurationSerializer::class)
public data class ProximityReaderConfiguration(
    /** Which issuers' documents the reader accepts. */
    val issuers: IssuerTrust,
    /**
     * The reader's key and certificate chain: with them, requests are
     * signed (reader authentication), so holders see who is asking. Null,
     * the default, sends unsigned requests.
     */
    val readerAuthentication: ReaderAuthentication? = null,
    /** Tolerates an issuer's clock this far off the reader's, at most an hour. */
    val maxClockSkewSeconds: Long? = null,
    /** Which roles' certificates are checked for revocation, and against which lists. */
    val revocation: Revocation = Revocation(),
    /** How a session's status check reads and keeps status and identifier lists. */
    val status: StatusLists = StatusLists(),
    /**
     * Whether a session checks a verified document's revocation status
     * before reporting it. Outside [development], it's required: null
     * throws `invalid_input`. With [StatusCheck.CHECK], a session reports
     * [ProximityReaderSession.State.Verified] only for a document whose
     * status is valid, or that has none ([VerifiedMdoc.status]), and fails
     * with `document_not_valid` otherwise. With [StatusCheck.REQUIRE_REFERENCE],
     * every document must have a status or identifier list and its checked status
     * must be valid. With [StatusCheck.DECLINE],
     * nothing checks it, for a reader where something else stands in. In
     * development, null is [StatusCheck.DECLINE]. Outside [development],
     * both checking modes need [StatusLists.maxAgeSeconds] in [status], or
     * [StatusLists.anyAge]: how old a list may be.
     */
    val statusCheck: StatusCheck? = null,
    /**
     * Relaxes what production requires, for a reader trying out a
     * development issuer's documents; null, the default, is production.
     * Never ship an app with it set. Without it, [ProximityReader]
     * requires a production reader's decisions, throwing `invalid_input`
     * otherwise: each role in [Revocation.roles] or [Revocation.declined],
     * and [IssuerTrust.anyIssuerForAnyType] with [IssuerTrust.roots]. With
     * it, a role in neither checks no revocation, and any IACA in
     * [IssuerTrust.roots] may issue any document type. [Development.roots]
     * is only for it (`invalid_input` otherwise). Refused
     * (`invalid_input`) unless the app called [OID4VC.allowDevelopment].
     */
    val development: Development? = null,
) {
    /** Which issuers' documents the reader accepts. */
    public data class IssuerTrust(
        /** PEM certificates: the IACAs whose mdocs the reader accepts. */
        val roots: String,
        /**
         * Each document type's own IACAs, as PEM certificates: a document of
         * a type named here must chain to them, not to [roots], so an
         * issuer trusted for one document type can't sign another. With it,
         * [roots] may be empty, and then only the types named here are
         * accepted.
         */
        val rootsByDocType: Map<String, String> = emptyMap(),
        /**
         * Declares that every IACA in [roots] may issue every document
         * type the reader asks for. Outside
         * [ProximityReaderConfiguration.development], [roots] needs it;
         * otherwise name each type's IACAs in [rootsByDocType].
         */
        val anyIssuerForAnyType: Boolean = false,
        /**
         * Also accepts a document signer certificate with no extended key
         * usage, which is refused by default for lacking the mDL document
         * signer's, for issuers whose document signers have none.
         */
        val acceptMDLSignerWithoutEKU: Boolean = false,
    )

    /**
     * The reader's key in the [KeyStore] and its PEM certificate chain,
     * leaf first: with both, requests are signed (reader authentication),
     * so holders see who is asking.
     */
    public data class ReaderAuthentication(
        /** The reader's key in the [KeyStore]. */
        val keyID: String,
        /**
         * The reader's PEM certificate chain, leaf first, for [keyID]. The
         * leaf should carry the mdoc reader authentication extended key
         * usage (1.0.18013.5.1.6).
         */
        val chain: String,
    )

    /** Which roles' certificates are checked for revocation, and against which lists. */
    public data class Revocation(
        /**
         * The roles whose certificate chains must pass a CRL check against
         * [crls]. A role listed fails closed for any CA it has no current CRL
         * from, until [ProximityReader.setCRLs] supplies one.
         */
        val roles: List<RevocationRole> = emptyList(),
        /**
         * The roles that decline checking revocation, for where something
         * else stands in for it. Outside
         * [ProximityReaderConfiguration.development], each role must be in
         * [roles] or here; a role can't be in both.
         */
        val declined: List<RevocationRole> = emptyList(),
        /**
         * PEM `X509 CRL` blocks: the Certificate Revocation Lists the roles in
         * [roles] are checked against. Replace them at runtime with
         * [ProximityReader.setCRLs] as they expire.
         */
        val crls: String = "",
        /**
         * PEM certificates of the CAs that issued certificates pinned in the
         * roots, for a role in [roles], as [WalletConfiguration.Revocation.crlIssuers].
         */
        val crlIssuers: String = "",
        /** Where [ProximityReader.refreshCRLs] fetches the lists from, as [WalletConfiguration.Revocation.distributionPoints]. */
        val distributionPoints: List<CRLDistributionPoint> = emptyList(),
        /**
         * Also fetches the distribution point each self-signed IACA in
         * [IssuerTrust.roots], [IssuerTrust.rootsByDocType] (with
         * [RevocationRole.ISSUER] or [RevocationRole.STATUS] in [roles]) and
         * [crlIssuers] names for its own list.
         */
        val distributionPointsFromRoots: Boolean = false,
        /** Refuses plain `http` distribution points. */
        val requireHTTPS: Boolean = false,
    )

    /** A reader's trust role whose certificates can be checked for revocation. */
    @Serializable
    public enum class RevocationRole {
        /** The document signer's certificate chain, when a document is verified. */
        @SerialName("issuer") ISSUER,

        /** A status list signer's, in `checkStatus`. */
        @SerialName("status") STATUS,
    }

    /** Whether a reader session checks a verified document's revocation status before reporting it. */
    @Serializable
    public enum class StatusCheck {
        /** Checked: a session reports [ProximityReaderSession.State.Verified] only for a document whose status is valid, or that has none. */
        @SerialName("check") CHECK,

        /** Not checked, for a reader where something else stands in. */
        @SerialName("decline") DECLINE,

        /** Require a valid status or identifier-list entry for every document. */
        @SerialName("require_reference") REQUIRE_REFERENCE,
    }
}

/**
 * [ProximityReaderConfiguration]'s wire form: the flat JSON object
 * `NewProximityReader` reads (ABI.md), its keys and their order as they
 * were before the options were grouped. `require_mdl_signer_eku`, which
 * did nothing, went at ABI 20: it is refused as unknown, as Go refuses it.
 */
@Serializable
internal data class ProximityReaderConfigurationJSON(
    @SerialName("issuer_roots") val issuerRoots: String,
    @SerialName("reader_key_id") val readerKeyID: String? = null,
    @SerialName("reader_chain") val readerChain: String? = null,
    @SerialName("max_clock_skew_seconds") val maxClockSkewSeconds: Long? = null,
    @SerialName("issuer_roots_by_doctype") val issuerRootsByDocType: Map<String, String> = emptyMap(),
    @SerialName("crls") val crls: String = "",
    @SerialName("revocation") val revocation: List<ProximityReaderConfiguration.RevocationRole> = emptyList(),
    @SerialName("crl_issuers") val crlIssuers: String = "",
    @SerialName("crl_distribution_points") val crlDistributionPoints: List<CRLDistributionPoint> = emptyList(),
    @SerialName("crl_distribution_points_from_roots") val crlDistributionPointsFromRoots: Boolean = false,
    @SerialName("crl_require_https") val crlRequireHTTPS: Boolean = false,
    @SerialName("accept_mdl_signer_without_eku") val acceptMDLSignerWithoutEKU: Boolean = false,
    @SerialName("no_revocation_check") val noRevocationCheck: List<ProximityReaderConfiguration.RevocationRole> = emptyList(),
    @SerialName("any_issuer_for_any_type") val anyIssuerForAnyType: Boolean = false,
    @SerialName("status") val statusCheck: ProximityReaderConfiguration.StatusCheck? = null,
    @SerialName("development") val development: Boolean = false,
    @SerialName("development_roots") val developmentRoots: String = "",
    @SerialName("status_max_bytes") val statusMaxBytes: Int = 0,
    @SerialName("identifier_list_max_bytes") val identifierListMaxBytes: Int = 0,
    @SerialName("status_cache_max_age_seconds") val statusCacheMaxAgeSeconds: Long = 0,
    @SerialName("status_cache_dir") val statusCacheDir: String? = null,
    @SerialName("status_max_age_seconds") val statusMaxAgeSeconds: Long = 0,
    @SerialName("status_any_age") val statusAnyAge: Boolean = false,
    @SerialName("status_audience") val statusAudience: String = "",
)

/** Encodes a [ProximityReaderConfiguration] as its flat [ProximityReaderConfigurationJSON], and decodes one from it. */
internal object ProximityReaderConfigurationSerializer : KSerializer<ProximityReaderConfiguration> {
    @OptIn(ExperimentalSerializationApi::class)
    override val descriptor: SerialDescriptor =
        SerialDescriptor("dev.idfoundry.oid4vcwallet.ProximityReaderConfiguration", ProximityReaderConfigurationJSON.serializer().descriptor)

    override fun serialize(encoder: Encoder, value: ProximityReaderConfiguration): Unit =
        encoder.encodeSerializableValue(ProximityReaderConfigurationJSON.serializer(), flat(value))

    override fun deserialize(decoder: Decoder): ProximityReaderConfiguration =
        grouped(decoder.decodeSerializableValue(ProximityReaderConfigurationJSON.serializer()))

    private fun flat(c: ProximityReaderConfiguration): ProximityReaderConfigurationJSON = ProximityReaderConfigurationJSON(
        issuerRoots = c.issuers.roots,
        readerKeyID = c.readerAuthentication?.keyID,
        readerChain = c.readerAuthentication?.chain,
        maxClockSkewSeconds = c.maxClockSkewSeconds,
        issuerRootsByDocType = c.issuers.rootsByDocType,
        crls = c.revocation.crls,
        revocation = c.revocation.roles,
        crlIssuers = c.revocation.crlIssuers,
        crlDistributionPoints = c.revocation.distributionPoints,
        crlDistributionPointsFromRoots = c.revocation.distributionPointsFromRoots,
        crlRequireHTTPS = c.revocation.requireHTTPS,
        acceptMDLSignerWithoutEKU = c.issuers.acceptMDLSignerWithoutEKU,
        noRevocationCheck = c.revocation.declined,
        anyIssuerForAnyType = c.issuers.anyIssuerForAnyType,
        statusCheck = c.statusCheck,
        development = c.development != null,
        developmentRoots = c.development?.roots ?: "",
        statusMaxBytes = c.status.maxBytes,
        identifierListMaxBytes = c.status.identifierListMaxBytes,
        statusCacheMaxAgeSeconds = c.status.cacheMaxAgeSeconds,
        statusCacheDir = c.status.cacheDir,
        statusMaxAgeSeconds = c.status.maxAgeSeconds,
        statusAnyAge = c.status.anyAge,
        statusAudience = c.status.audience,
    )

    // One of reader_key_id and reader_chain without the other is kept,
    // the missing one empty, for Go to refuse as it did.
    private fun grouped(j: ProximityReaderConfigurationJSON): ProximityReaderConfiguration = ProximityReaderConfiguration(
        issuers = ProximityReaderConfiguration.IssuerTrust(
            roots = j.issuerRoots,
            rootsByDocType = j.issuerRootsByDocType,
            anyIssuerForAnyType = j.anyIssuerForAnyType,
            acceptMDLSignerWithoutEKU = j.acceptMDLSignerWithoutEKU,
        ),
        readerAuthentication = if (j.readerKeyID == null && j.readerChain == null) null
        else ProximityReaderConfiguration.ReaderAuthentication(j.readerKeyID ?: "", j.readerChain ?: ""),
        maxClockSkewSeconds = j.maxClockSkewSeconds,
        revocation = ProximityReaderConfiguration.Revocation(
            roles = j.revocation,
            declined = j.noRevocationCheck,
            crls = j.crls,
            crlIssuers = j.crlIssuers,
            distributionPoints = j.crlDistributionPoints,
            distributionPointsFromRoots = j.crlDistributionPointsFromRoots,
            requireHTTPS = j.crlRequireHTTPS,
        ),
        status = StatusLists(
            j.statusMaxBytes, j.identifierListMaxBytes, j.statusCacheMaxAgeSeconds, j.statusCacheDir, j.statusMaxAgeSeconds, j.statusAnyAge, j.statusAudience,
        ),
        statusCheck = j.statusCheck,
        development = Development.decoded(j.development, j.developmentRoots),
    )
}

/**
 * An ISO/IEC 18013-5 mdoc reader: a verifier asking for an mdoc in
 * person over BLE. It needs no [Wallet]. [keyStore] holds the reader's
 * key, [ProximityReaderConfiguration.ReaderAuthentication.keyID]; null for a reader
 * that doesn't sign.
 */
public class ProximityReader internal constructor(configuration: ProximityReaderConfiguration, keyStore: KeyStore?, version: Int) {
    /** Opens a reader with the linked Go core. */
    public constructor(configuration: ProximityReaderConfiguration, keyStore: KeyStore? = null) :
        this(configuration, keyStore, OID4VC.abiVersion)

    init { OID4VC.checkABI(version) }
    private val adapter = keyStore?.let(::KeyStoreAdapter)
    private val handle: MobileProximityReader = OID4VC.wrap {
        OID4VC.checkDevelopment(configuration.development != null)
        val configJSON = json.encodeToString(ProximityReaderConfiguration.serializer(), configuration)
        Mobile.newProximityReaderWithPlatformTrust(
            StatusCacheKey.configuration(configJSON, configuration.status.cacheDir), adapter,
            AndroidPlatformTrust.takeIf { configuration.development == null },
        )
    }

    /**
     * Reads the holder's [qrCode] and starts a session asking for
     * [docType]'s [elements] (namespace → identifiers): it scans for the
     * holder, or advertises for it, as the holder's QR code offers. It
     * throws [ProximityException] for a missing permission, and
     * [WalletException] (`invalidInput`) for a QR code it can't use.
     */
    public fun start(
        context: Context,
        qrCode: String,
        docType: String,
        elements: Map<String, List<String>>,
        timeouts: ProximityTimeouts = ProximityTimeouts(),
    ): ProximityReaderSession = start(context, qrCode, listOf(DocumentRequest(docType, elements)), timeouts)

    /** A document a reader asks for, using name lists or explicit retention flags. */
    public sealed interface RequestedDocument {
        /** The document type the holder is asked to present. */
        public val docType: String
    }

    /**
     * Requests elements without retaining them.
     *
     * @property docType The requested document type.
     * @property elements The requested elements: namespace → identifiers.
     */
    public data class DocumentRequest(override val docType: String, val elements: Map<String, List<String>>) : RequestedDocument

    /**
     * Requests elements with the retention flags the holder sees before consent.
     *
     * @property docType The requested document type.
     * @property elements Maps each namespace and element identifier to whether the reader intends to retain that element.
     */
    public data class DocumentRequestWithRetention(
        override val docType: String,
        val elements: Map<String, Map<String, Boolean>>,
    ) : RequestedDocument

    /**
     * [start] asking for several [documents] at once, each of a
     * different type, at most eight. The holder may answer any of them:
     * [ProximityReaderSession.State.Verified.documents] has each one it
     * did, so check each one needed came back.
     */
    public fun start(
        context: Context,
        qrCode: String,
        documents: List<RequestedDocument>,
        timeouts: ProximityTimeouts = ProximityTimeouts(),
    ): ProximityReaderSession {
        ProximityPermissions.require(context, ProximityPermissions.reader)
        val session = OID4VC.wrap { handle.start(qrCode) }
        return ProximityReaderSession(session, documents, timeouts) { e ->
            val uuid = UUID.fromString(e.serviceUUID)
            if (e.bleMode == "central_client") {
                GattServerTransport(context.applicationContext, uuid, GattCharacteristics.centralClient, Base64.getDecoder().decode(e.ident))
            } else {
                GattClientTransport(context.applicationContext, uuid, GattCharacteristics.peripheralServer)
            }
        }
    }

    /**
     * Replaces the Certificate Revocation Lists the configuration's
     * [ProximityReaderConfiguration.Revocation.roles] are checked against
     * with [pem]'s `X509 CRL` blocks, for sessions already started too.
     * CRLs expire at their nextUpdate: fetch fresh ones and call this
     * before then. Text holding anything else, or a CA's list older than
     * the one held, throws [WalletException] (`invalidInput`) and keeps
     * the lists as they were; empty text removes them all.
     */
    public fun setCRLs(pem: String) {
        OID4VC.wrap { handle.setCRLs(pem) }
    }

    /**
     * Fetches the configuration's CRL distribution points and keeps each
     * current list its CA signed that isn't older than the one held, for
     * sessions already started too, as [Wallet.refreshCRLs].
     */
    public suspend fun refreshCRLs(): CRLRefreshResult =
        CRLRefreshResult.of(OID4VC.cancellable { op -> handle.refreshCRLs(op) })

    internal fun startWith(qrCode: String, docType: String, elements: Map<String, List<String>>, timeouts: ProximityTimeouts, transport: ProximityTransport): ProximityReaderSession =
        startWith(qrCode, listOf(DocumentRequest(docType, elements)), timeouts, transport)

    internal fun startWith(qrCode: String, documents: List<RequestedDocument>, timeouts: ProximityTimeouts, transport: ProximityTransport): ProximityReaderSession =
        ProximityReaderSession(OID4VC.wrap { handle.start(qrCode) }, documents, timeouts) { transport }

    internal fun startNfcWith(hs: ByteArray, hr: ByteArray?, docType: String, elements: Map<String, List<String>>, timeouts: ProximityTimeouts, nfcData: Boolean, transport: ProximityTransport): ProximityReaderSession {
        val session = OID4VC.wrap {
            when {
                nfcData && hr != null -> handle.startFromNegotiatedNFCDataHandover(hs, hr)
                nfcData -> handle.startFromNFCDataHandover(hs)
                hr != null -> handle.startFromNegotiatedHandover(hs, hr)
                else -> handle.startFromHandover(hs)
            }
        }
        return ProximityReaderSession(session, listOf(DocumentRequest(docType, elements)), timeouts, usesNfcData = nfcData) { transport }
    }

    /**
     * Reads static or negotiated NFC handover from [tag], then starts BLE
     * or classic NFC-only retrieval according to the selected carrier.
     * Obtain the tag through Android reader mode with FLAG_READER_SKIP_NDEF_CHECK.
     * Call from a coroutine; cancellation closes the tag. NFC removal after the
     * handover does not end BLE. Bluetooth permissions must already be granted
     * for BLE retrieval; NFC-only retrieval does not require them.
     */
    public suspend fun startFromNfc(
        context: Context,
        tag: android.nfc.Tag,
        docType: String,
        elements: Map<String, List<String>>,
        timeouts: ProximityTimeouts = ProximityTimeouts(),
    ): ProximityReaderSession = startFromNfc(context, tag, listOf(DocumentRequest(docType, elements)), timeouts)

    /**
     * [startFromNfc] asking for several [documents] at once, as
     * [start] with documents does.
     */
    public suspend fun startFromNfc(
        context: Context,
        tag: android.nfc.Tag,
        documents: List<RequestedDocument>,
        timeouts: ProximityTimeouts = ProximityTimeouts(),
    ): ProximityReaderSession {
        val hr = OID4VC.wrap { Mobile.newNFCHandoverRequestWithNFCData("[\"peripheral_server\",\"central_client\"]", 255, 256) }
        val connection = NfcTagConnection(tag)
        var retained = false
        try {
            val handover = try { withTimeout(timeouts.connect) { connection.read(hr) } }
            catch (e: TimeoutCancellationException) { throw ProximityException(ProximityException.Reason.TimedOut, "NFC handover timed out", e) }
            val dataParameters = runCatching {
                decode<NfcDataParametersJSON>(Mobile.parseNfcDataParameters(handover.hs))
            }.getOrNull()
            if (dataParameters != null) {
                val session = OID4VC.wrap {
                    if (handover.hr == null) handle.startFromNFCDataHandover(handover.hs)
                    else handle.startFromNegotiatedNFCDataHandover(handover.hs, handover.hr)
                }
                connection.allowConsentDelay(timeouts.idle.inWholeMilliseconds.coerceIn(1, Int.MAX_VALUE.toLong()).toInt())
                val transport = NfcDataReaderTransport(connection::exchange, connection::close, connection.maxTransceive, dataParameters)
                return ProximityReaderSession(session, documents, timeouts, usesNfcData = true) { transport }.also { retained = true }
            }
            connection.close()
            ProximityPermissions.require(context, ProximityPermissions.reader)
            val session = OID4VC.wrap {
                if (handover.hr == null) handle.startFromHandover(handover.hs)
                else handle.startFromNegotiatedHandover(handover.hs, handover.hr)
            }
            return ProximityReaderSession(session, documents, timeouts) { e ->
            val app = context.applicationContext
            val uuid = UUID.fromString(e.serviceUUID)
            if (e.bleMode == "central_client") {
                GattServerTransport(app, uuid, GattCharacteristics.centralClient, Base64.getDecoder().decode(e.ident))
            } else {
                GattClientTransport(app, uuid, GattCharacteristics.peripheralServer)
            }
        }
        } finally { if (!retained) connection.close() }
    }
}

/** One reader session: follow [state] to [State.Verified] or another final state. */
public class ProximityReaderSession internal constructor(
    private val handle: MobileProximityReaderSession,
    private val documents: List<ProximityReader.RequestedDocument>,
    private val timeouts: ProximityTimeouts,
    /** Whether this session exchanges messages over NFC rather than BLE. */
    public val usesNfcData: Boolean = false,
    transportFor: (ReaderEngagementJSON) -> ProximityTransport,
) {
    /** Where the session is: follow [state]. */
    public sealed interface State {
        /** Looking for the holder's device, or waiting for it to connect. */
        public data object Connecting : State

        /** Connected: the request is sent, and the holder is deciding. */
        public data object WaitingForResponse : State

        /**
         * The mdoc verified.
         *
         * @property result The verified mdoc: the first, for several.
         * @property documents Every verified mdoc, in the response's order: for a request
         * of several documents, the ones the holder answered.
         */
        public data class Verified(val result: VerifiedMdoc, val documents: List<VerifiedMdoc> = listOf(result)) : State

        /** The holder declined (not authenticated: anyone nearby could send that). */
        public data object Declined : State

        /** [cancel] was called. */
        public data object Cancelled : State

        /**
         * The session failed: [error] is a [ProximityException] or [WalletException].
         *
         * @property error A [ProximityException] or a [WalletException].
         */
        public data class Failed(val error: Exception) : State

        /** Whether the session is over. */
        public val isFinal: Boolean get() = this is Verified || this is Declined || this is Cancelled || this is Failed
    }

    private val engagement: ReaderEngagementJSON = decode(handle.engagement())

    /** Whether requests carry reader authentication. */
    public val signed: Boolean = engagement.signed

    /**
     * Whether the session checks a verified document's revocation status before reporting it
     * [State.Verified] ([ProximityReaderConfiguration.statusCheck]).
     */
    public val checksStatus: Boolean = engagement.checkStatus

    /** The BLE mode selected; meaningful only when [usesNfcData] is false. */
    public val mode: ProximityBLEMode = ProximityBLEMode.entries.first { it.rawValue == engagement.bleMode }

    private val _state = MutableStateFlow<State>(State.Connecting)
    /**
     * The session's state: [State.Connecting] first, until one of the final states
     * ([State.isFinal]).
     */
    public val state: StateFlow<State> = _state.asStateFlow()

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val transport = transportFor(engagement)

    init {
        scope.launch { run() }
    }

    private suspend fun run() {
        try {
            // The time to find the holder's device: to connect, and to pass
            // over devices whose answers aren't the holder's (ReaderExchange).
            val deadline = TimeSource.Monotonic.markNow() + timeouts.connect
            try {
                withTimeout(timeouts.connect) { transport.connect() }
            } catch (e: TimeoutCancellationException) {
                throw ProximityException(ProximityException.Reason.TimedOut, "the holder's device wasn't found", e)
            }
            // The reader speaks first: as GATT server (central client
            // mode), to the first device that started the session.
            transport.commit()
            val requests = documents.map { document ->
                val elements = when (document) {
                    is ProximityReader.DocumentRequest -> json.encodeToJsonElement(document.elements)
                    is ProximityReader.DocumentRequestWithRetention -> json.encodeToJsonElement(document.elements)
                }
                DocumentRequestJSON(document.docType, elements)
            }
            val requestsJSON = json.encodeToString(ListSerializer(DocumentRequestJSON.serializer()), requests)
            val request = decode<SendJSON>(OID4VC.offMain { handle.requestDocuments(requestsJSON) })
            // In mdoc peripheral server mode the reader connects to whichever
            // device advertises the holder's service UUID: each answer is tried.
            val passesOver = !usesNfcData && mode == ProximityBLEMode.PERIPHERAL_SERVER
            val event = ReaderExchange(
                transport, passesOver, deadline, timeouts.idle,
                handle = { answer -> decode(if (passesOver) handle.tryHandleMessage(answer) else handle.handleMessage(answer)) },
                sent = { _state.compareAndSet(State.Connecting, State.WaitingForResponse) },
            ).run(request.send)
            sendLast(event)
            finish(
                when {
                    event.event == "verified" && event.verified != null ->
                        settled((event.documents ?: listOf(event.verified)).map { it.toVerified() })
                    event.reason == "declined" -> State.Declined
                    else -> State.Failed(WalletException.from(Exception(event.error ?: "[protocol] the session failed")))
                },
            )
        } catch (e: CancellationException) {
            throw e
        } catch (e: ProximityTransportException) {
            finish(State.Failed(transportFailure(e)))
        } catch (e: ProximityException) {
            terminate()
            finish(State.Failed(e))
        } catch (e: WalletException) {
            terminate()
            finish(State.Failed(e))
        } catch (e: Exception) {
            finish(State.Failed(WalletException(WalletException.Code.internal, null, e.toString())))
        }
    }

    /**
     * The final state for [mdocs], which verified: [State.Verified], unless the configuration
     * checks status and it isn't [MdocStatus.Valid] or [MdocStatus.NoStatus] (a
     * [WalletException] `document_not_valid`, its [WalletException.protocolError] the status as
     * the list says it), or the check failed. The connection is closed first: the status list is
     * fetched over the network. Cancellation propagates.
     */
    private suspend fun settled(mdocs: List<VerifiedMdoc>): State {
        if (!checksStatus) return State.Verified(mdocs[0], mdocs)
        transport.close()
        return try {
            val checked = decode<MdocStatusJSON>(OID4VC.cancellable { op -> handle.checkStatus(op) })
            val text = checked.status
            when (val status = mdocStatusOf(text)) {
                MdocStatus.Valid, MdocStatus.NoStatus -> {
                    // Each document's own status; one alone has the combined one.
                    val each = mdocs.mapIndexed { i, m -> m.copy(status = checked.statuses.getOrNull(i)?.let(::mdocStatusOf) ?: status) }
                    State.Verified(each[0], each)
                }
                else -> State.Failed(
                    WalletException(WalletException.Code.documentNotValid, text, "the document's revocation status is $text"),
                )
            }
        } catch (e: WalletException) {
            State.Failed(e)
        }
    }

    /** Ends the session now, from any state. */
    public fun cancel() {
        if (_state.value.isFinal) return
        cancelling = true
        scope.launch {
            withTimeoutOrNull(2.seconds) { terminate() }
            finish(State.Cancelled)
        }
    }

    /** Set by cancel: the holder disconnecting on its termination doesn't end the session as a failure. */
    @Volatile
    private var cancelling = false

    private suspend fun terminate() {
        val message = decode<SendJSON>(handle.terminate()).send
        if (_state.value is State.WaitingForResponse) runCatching { transport.send(message) }
    }

    /**
     * Sends the session's last message, if any. BLE ends with State 0x02 on
     * close. NFC has no such signal, so an NFC-only session that got an
     * answer ends with session termination (status 20), and waits briefly
     * for that exchange before the tag closes: a holder keeping the session
     * open for another request would otherwise see only a lost field.
     */
    private suspend fun sendLast(event: ReaderEventJSON) {
        if (!usesNfcData) {
            event.send?.let { runCatching { transport.send(it) } }
            return
        }
        val last = event.send ?: if (event.reason == "declined") return else decode<SendJSON>(handle.terminate()).send
        runCatching {
            transport.send(last)
            withTimeoutOrNull(LAST_NFC_MESSAGE_TIMEOUT) { transport.receive() }
        }
    }

    private companion object {
        val LAST_NFC_MESSAGE_TIMEOUT = 1.seconds
    }

    private fun finish(final: State) {
        if (cancelling && final != State.Cancelled) return
        while (true) {
            val current = _state.value
            if (current.isFinal) return
            if (_state.compareAndSet(current, final)) break
        }
        transport.close()
        scope.cancel()
    }

    /**
     * Checks the revocation status of the mdoc the session verified: fetches the Token Status List
     * its MSO names, over https from a public address, and verifies it's signed under the
     * certificate the MSO names or else under the CA that signed the document signer (ISO/IEC
     * 18013-5 §12.3.6). Rely on the document only when this is [MdocStatus.Valid] or
     * [MdocStatus.NoStatus]. Call it once the session is [State.Verified]; before, it throws a
     * [WalletException] with code `wrong_step`. A failed fetch is `network`, a list that doesn't
     * verify `protocol`; cancelling the coroutine cancels it. The list covers many documents, so
     * fetching it doesn't tell its publisher which one was presented.
     */
    public suspend fun checkStatus(): MdocStatus =
        mdocStatusOf(decode<MdocStatusJSON>(OID4VC.cancellable { op -> handle.checkStatus(op) }).status)
}

/** A verified mdoc, as a [ProximityReaderSession] received it. */
public data class VerifiedMdoc(
    /** The mdoc's document type. */
    val doctype: String,
    /** The disclosed elements: namespace → identifier → value, byte strings as base64 and dates as their text. */
    val claims: JsonObject,
    /** Any device-signed elements. */
    val deviceSignedClaims: JsonObject?,
    /**
     * The document signer certificate's subject common name, for display: any document signer
     * under a trusted IACA can choose it, so decide on [issuerChain].
     */
    val issuer: String,
    /** The common name of the IACA it chains to, for display. */
    val trustAnchor: String,
    /** When the mdoc's signed data (its MSO) became valid. */
    val validFrom: Instant,
    /** When it expires. */
    val validUntil: Instant,
    /** "signature" or "mac". */
    val deviceAuth: String,
    /**
     * The MSO's status list reference, unchecked: call
     * [ProximityReaderSession.checkStatus] before relying on the document.
     */
    val statusList: StatusListReference?,
    /**
     * The document signer's verified certificate path, leaf first, ending at the IACA in
     * [ProximityReaderConfiguration.IssuerTrust.roots] it chains to: decide which issuers to accept on
     * it.
     */
    val issuerChain: List<X509Certificate> = emptyList(),
    /**
     * The MSO's identifier list reference (ISO/IEC 18013-5 §12.3.6.4), unchecked, beside or
     * instead of [statusList]: either may revoke the document, and
     * [ProximityReaderSession.checkStatus] checks both.
     */
    val identifierList: IdentifierListReference? = null,
    /**
     * Its checked status. Under [ProximityReaderConfiguration.StatusCheck.REQUIRE_REFERENCE],
     * every verified document has [MdocStatus.Valid]. CHECK also accepts [MdocStatus.NoStatus].
     * With DECLINE, this is null.
     */
    val status: MdocStatus? = null,
    /**
     * Each answered age question of an mDL or a Photo ID and its signed claim, in
     * [MdocPresentation.ageNamespace].
     */
    val ageAnswers: Map<String, String> = emptyMap(),
) {
    /**
     * Where the mdoc's status is published: a Token Status List at [uri], and the mdoc's [index]
     * in it.
     *
     * @property uri The status list's URL.
     * @property index The mdoc's index in the list.
     */
    public data class StatusListReference(val uri: String, val index: Long)

    /**
     * Where the mdoc's revocation is published: an identifier list at [uri], which names the
     * mdoc's [id] if it's revoked.
     *
     * @property uri The identifier list's URL.
     * @property id The mdoc's identifier, as base64.
     */
    public data class IdentifierListReference(val uri: String, val id: String)
}

@Serializable
internal data class ReaderEngagementJSON(
    @SerialName("service_uuid") val serviceUUID: String,
    @SerialName("ble_mode") val bleMode: String,
    val ident: String = "",
    val signed: Boolean = false,
    @SerialName("check_status") val checkStatus: Boolean = false,
)

@Serializable
internal data class ReaderEventJSON(
    val event: String,
    val verified: VerifiedJSON? = null,
    val documents: List<VerifiedJSON>? = null,
    @Serializable(Base64Serializer::class) val send: ByteArray? = null,
    val reason: String? = null,
    val error: String? = null,
)

@Serializable
internal data class VerifiedJSON(
    val doctype: String,
    val claims: JsonObject,
    @SerialName("device_signed_claims") val deviceSignedClaims: JsonObject? = null,
    @SerialName("age_answers") val ageAnswers: Map<String, String> = emptyMap(),
    val issuer: String = "",
    @SerialName("trust_anchor") val trustAnchor: String = "",
    @SerialName("valid_from") @Serializable(InstantSerializer::class) val validFrom: Instant,
    @SerialName("valid_until") @Serializable(InstantSerializer::class) val validUntil: Instant,
    @SerialName("device_auth") val deviceAuth: String,
    val status: StatusJSON? = null,
    @SerialName("issuer_chain") val issuerChain: List<String> = emptyList(),
) {
    /**
     * [idx] is left out when 0, and an identifier list has none; a status list's carries the
     * identifier list the MSO names too.
     */
    @Serializable
    data class StatusJSON(
        val type: String? = null,
        val uri: String,
        val idx: Long = 0,
        val id: String? = null,
        @SerialName("identifier_list") val identifierList: IdentifierListJSON? = null,
    )

    @Serializable
    data class IdentifierListJSON(val uri: String, val id: String)

    fun toVerified(): VerifiedMdoc {
        val factory = CertificateFactory.getInstance("X.509")
        val chain = issuerChain.mapNotNull { der ->
            runCatching { factory.generateCertificate(ByteArrayInputStream(Base64.getDecoder().decode(der))) as X509Certificate }.getOrNull()
        }
        return VerifiedMdoc(
            doctype, claims, deviceSignedClaims, issuer, trustAnchor, validFrom, validUntil, deviceAuth,
            status?.takeIf { it.type == null || it.type == "status_list" }?.let { VerifiedMdoc.StatusListReference(it.uri, it.idx) },
            chain,
            status?.let { s ->
                if (s.type == "identifier_list" && s.id != null) {
                    VerifiedMdoc.IdentifierListReference(s.uri, s.id)
                } else {
                    s.identifierList?.let { VerifiedMdoc.IdentifierListReference(it.uri, it.id) }
                }
            },
            ageAnswers = ageAnswers,
        )
    }
}

/** A verified mdoc's revocation status, as [ProximityReaderSession.checkStatus] found it. */
public sealed interface MdocStatus {
    /** Neither revoked nor suspended. */
    public data object Valid : MdocStatus

    /** Revoked for good (the list's `invalid`). */
    public data object Revoked : MdocStatus

    /** Suspended, for now. */
    public data object Suspended : MdocStatus

    /**
     * A status the issuer's list defines itself, as "0x" and its value.
     *
     * @property value The status, as "0x" and its value.
     */
    public data class Other(val value: String) : MdocStatus

    /** The MSO names no revocation list. */
    public data object NoStatus : MdocStatus

    /**
     * The MSO's status names no mechanism the reader knows, and no list says otherwise than
     * valid: the status isn't known. Before OID4VCWallet 0.22.0, also an MSO naming an
     * identifier list (ISO/IEC 18013-5 §12.3.6.4), which is now checked.
     */
    public data object Unknown : MdocStatus
}

/** [text], CheckStatus's status, as an [MdocStatus]. */
internal fun mdocStatusOf(text: String): MdocStatus = when (text) {
    "valid" -> MdocStatus.Valid
    "invalid" -> MdocStatus.Revoked
    "suspended" -> MdocStatus.Suspended
    "none" -> MdocStatus.NoStatus
    "unknown" -> MdocStatus.Unknown
    else -> MdocStatus.Other(text)
}

@Serializable
internal data class MdocStatusJSON(val status: String, val statuses: List<String> = emptyList())

/** One document of [ProximityReaderSession]'s request, as the gomobile layer takes it. */
@Serializable
internal data class DocumentRequestJSON(@SerialName("doctype") val docType: String, val elements: JsonElement)
