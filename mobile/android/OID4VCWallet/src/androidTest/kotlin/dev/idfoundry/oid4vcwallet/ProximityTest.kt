package dev.idfoundry.oid4vcwallet

import android.app.KeyguardManager
import android.os.Build
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assume.assumeTrue
import kotlin.time.Duration.Companion.minutes
import dev.idfoundry.oid4vcwallet.gomobile.mobile.Mobile
import androidx.test.ext.junit.runners.AndroidJUnit4
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Job
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancel
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.launch
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.channels.ClosedReceiveChannelException
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.delay
import kotlinx.coroutines.withTimeout
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import kotlin.time.Duration.Companion.seconds

/** One end of an in-memory transport: what BLE carries, without the radio. */
internal class PipeTransport : ProximityTransport {
    lateinit var peer: PipeTransport
    private val inbox = Channel<ByteArray>(Channel.UNLIMITED)
    private val connected = CompletableDeferred<Unit>()

    /** Whether the other end connects at all: false for a reader that never comes. */
    var peerConnects = true

    /** Whether closing this end ends the other's: false for a reader that stays connected. */
    var closingEndsPeer = true
    @Volatile var closed = false
        private set

    override suspend fun connect() {
        connected.complete(Unit)
        if (!peerConnects) CompletableDeferred<Unit>().await()
        peer.connected.await()
    }

    override suspend fun send(message: ByteArray) {
        if (peer.inbox.trySend(message).isFailure) throw ProximityTransportException("the other end is closed", peerEnded = true)
    }

    override suspend fun receive(): ByteArray =
        try {
            inbox.receive()
        } catch (e: ClosedReceiveChannelException) {
            throw ProximityTransportException("the other end closed", peerEnded = true, cause = e)
        }

    override fun close() {
        closed = true
        inbox.close()
        if (closingEndsPeer) peer.inbox.close()
    }

    companion object {
        fun pair(): Pair<PipeTransport, PipeTransport> {
            val a = PipeTransport()
            val b = PipeTransport()
            a.peer = b
            b.peer = a
            return a to b
        }
    }
}

/**
 * A [PipeTransport] end that reports each receive's return, message or
 * failure, and can hold each send, once delivered, until released.
 */
internal class WatchedTransport(private val inner: PipeTransport) : ProximityTransport by inner {
    val received = Channel<Unit>(Channel.UNLIMITED)
    @Volatile var holdSends: CompletableDeferred<Unit>? = null

    override suspend fun send(message: ByteArray) {
        inner.send(message)
        holdSends?.await()
    }

    override suspend fun receive(): ByteArray =
        try {
            inner.receive()
        } finally {
            received.trySend(Unit)
        }

    fun drainReceived() {
        while (received.tryReceive().isSuccess) Unit
    }
}

/**
 * In-person presentation through the Kotlin API, holder and reader in
 * one process over an in-memory transport: the Go sessions, Android
 * Keystore signing and both state machines, without BLE.
 */
@RunWith(AndroidJUnit4::class)
class ProximityTest {
    @Test fun verifiedAgeAnswers() {
        fun result(member: String): VerifiedMdoc = json.decodeFromString(
            VerifiedJSON.serializer(),
            """{"doctype":"org.iso.18013.5.1.mDL","claims":{},"valid_from":"2026-10-01T00:00:00Z","valid_until":"2027-10-01T00:00:00Z","device_auth":"signature"$member}""",
        ).toVerified()

        assertEquals(emptyMap<String, String>(), result("").ageAnswers)
        assertEquals(mapOf("age_over_17" to "age_over_18"), result(""","age_answers":{"age_over_17":"age_over_18"}""").ageAnswers)
    }

    private val prefix = "org.idfoundry.oid4vcgo.proximity.${System.nanoTime()}."
    private val envs = mutableListOf<TestEnv>()
    private val keys = AndroidKeystoreKeyStore(AndroidKeystoreKeyStore.Options(holderUserAuthentication = false, aliasPrefix = prefix))
    private val timeouts = ProximityTimeouts(connect = 10.seconds, request = 10.seconds, idle = 30.seconds)

    @After
    fun cleanUp() {
        envs.forEach { it.close() }
        keys.deleteKeys(emptySet())
    }

    private class Setup(val wallet: Wallet, val reader: ProximityReader, val mdocID: String, val env: TestEnv)

    /** A wallet holding the test mdoc and recognizing the test reader, and that reader. */
    private suspend fun setup(
        signed: Boolean = true,
        requireTrusted: Boolean = false,
        holderKeys: KeyStore = keys,
        deviceAuth: WalletConfiguration.ProximityDeviceAuth = WalletConfiguration.ProximityDeviceAuth.SIGNATURE,
        env: TestEnv = TestEnv(),
        statusCheck: ProximityReaderConfiguration.StatusCheck = ProximityReaderConfiguration.StatusCheck.CHECK,
    ): Setup {
        envs += env
        val readerSetup = json.parseToJsonElement(env.env.proximityReader(KeyStoreAdapter(keys))).jsonObject
        val readerConfig = json.decodeFromString(ProximityReaderConfiguration.serializer(), readerSetup["reader_config"]!!.jsonPrimitive.content)
            .copy(statusCheck = statusCheck)
        val wallet = Wallet(
            env.configuration.let {
                it.copy(
                    verifiers = it.verifiers.copy(
                        mdocReaderRoots = readerSetup["mdoc_reader_roots"]!!.jsonPrimitive.content,
                        mdocReaderRequireEKU = true,
                        requireTrustedMdocReader = requireTrusted,
                    ),
                    presentation = it.presentation.copy(proximityDeviceAuth = deviceAuth),
                )
            },
            holderKeys, InMemoryCredentialStore(), ProviderOf(env),
        )
        val s = wallet.startIssuance(env.env.authorizationCodeOffer())
        s.completeAuthorization(env.approve(s.beginAuthorization()))
        val mdocID = s.requestCredentials().credentials.first { it.format == "mso_mdoc" }.id
        s.close()
        val reader = if (signed) {
            ProximityReader(readerConfig, keys)
        } else {
            ProximityReader(ProximityReaderConfiguration(issuers = readerConfig.issuers, development = Development()))
        }
        return Setup(wallet, reader, mdocID, env)
    }

    private fun start(s: Setup, modes: Set<ProximityBLEMode> = setOf(ProximityBLEMode.PERIPHERAL_SERVER)): Pair<ProximityPresentation, ProximityReaderSession> {
        val (holderEnd, readerEnd) = PipeTransport.pair()
        val holder = s.wallet.startProximityPresentation(timeouts, holderEnd, modes)
        val reader = s.reader.startWith(holder.qrCode, DOC_TYPE, mapOf(NAMESPACE to listOf("family_name", "given_name")), timeouts, readerEnd)
        return holder to reader
    }

    private suspend fun <S> awaitFinal(flow: kotlinx.coroutines.flow.StateFlow<S>, isFinal: (S) -> Boolean): S =
        withTimeout(30.seconds) { flow.first(isFinal) }

    private suspend fun awaitRequest(holder: ProximityPresentation): ProximityPresentation.Request =
        (
            withTimeout(30.seconds) {
                holder.state.first { it is ProximityPresentation.State.RequestReceived || it.isFinal }
            } as? ProximityPresentation.State.RequestReceived
            ?: throw AssertionError("no request: ${holder.state.value}")
            ).request

    /**
     * The request snapshot's decoding of request_info: missing (an older Go side) and null are
     * both no information; present information keeps empty collections, several use cases,
     * int32 boundary codes, and signed apart from the reader's trust.
     */
    @Test
    fun requestInfoDecoding() {
        val reader = """{"status":"untrusted","claimed_name":"Shop","chain":[]}"""
        val documents = """[{"doctype":"$DOC_TYPE","elements":[]}]"""

        val missing = decodeProximityRequest("""{"abi":15,"reader":$reader,"documents":$documents}""")
        assertEquals(null, missing.requestInfo)
        val explicitNull = decodeProximityRequest("""{"abi":15,"reader":$reader,"documents":$documents,"request_info":null}""")
        assertEquals(null, explicitNull.requestInfo)

        val trusted = decodeProximityRequest(
            """{"abi":16,"reader":{"status":"trusted","name":"Shop","chain":[]},"documents":$documents,"request_info":{"use_cases":[],"signed":true,"signed_by_trusted_reader":true}}""",
        )
        assertEquals(true, trusted.requestInfo?.signedByTrustedReader)

        val empty = decodeProximityRequest("""{"abi":15,"reader":$reader,"documents":$documents,"request_info":{"use_cases":[],"signed":false}}""")
        assertEquals(ProximityPresentation.RequestInfo(emptyList(), signed = false), empty.requestInfo)

        val present = decodeProximityRequest(
            """{"abi":15,"reader":$reader,"documents":$documents,"request_info":{"use_cases":[""" +
                """{"mandatory":true,"document_sets":[[0],[0,0]],"purpose_hints":{"org.example.max":2147483647,"org.example.min":-2147483648}},""" +
                """{"mandatory":false,"document_sets":[],"purpose_hints":{},"future_field":1}""" +
                """],"signed":true,"future_member":"x"}}""",
        )
        val info = present.requestInfo ?: throw AssertionError("no requestInfo")
        assertTrue(info.signed)
        assertEquals(false, info.signedByTrustedReader)
        // Signed coverage, yet the reader stays untrusted: the two are separate.
        assertEquals(ProximityReaderIdentity.Status.Untrusted, present.reader.status)
        assertEquals(
            listOf(
                ProximityPresentation.UseCase(true, listOf(listOf(0), listOf(0, 0)), mapOf("org.example.max" to Int.MAX_VALUE, "org.example.min" to Int.MIN_VALUE)),
                ProximityPresentation.UseCase(false, emptyList(), emptyMap()),
            ),
            info.useCases,
        )
        // Existing two-argument constructor calls still compile.
        assertEquals(null, ProximityPresentation.Request(present.reader, present.documents).requestInfo)
    }

    /**
     * Each document's request_info: missing (an older Go side) and null are both no
     * information; present information keeps alternatives in order and issuer identifiers as
     * bytes, empty arrays empty.
     */
    @Test
    fun documentRequestInfoDecoding() {
        val reader = """{"status":"trusted","name":"Shop","chain":[]}"""
        fun document(requestInfo: String?): MdocPresentation.Document {
            val member = requestInfo?.let { ""","request_info":$it""" } ?: ""
            return decodeProximityRequest("""{"abi":15,"reader":$reader,"documents":[{"doctype":"$DOC_TYPE","elements":[]$member}]}""").documents.single()
        }

        assertEquals(null, document(null).requestInfo)
        assertEquals(null, document("null").requestInfo)
        assertEquals(
            ProximityPresentation.DocumentRequestInfo(emptyList(), emptyList()),
            document("""{"alternative_data_elements":[],"issuer_identifiers":[]}""").requestInfo,
        )
        val info = document(
            """{"alternative_data_elements":[{"requested_element":{"namespace":"ns","identifier":"age_over_18"},""" +
                """"alternative_element_sets":[[{"namespace":"ns","identifier":"age_in_years"}],""" +
                """[{"namespace":"ns","identifier":"birth_date"},{"namespace":"other","identifier":"x"}]]}],""" +
                """"issuer_identifiers":["+/8=","AQ=="],"future_member":1}""",
        ).requestInfo
        fun ref(namespace: String, identifier: String) = ProximityPresentation.ElementReference(namespace, identifier)
        assertEquals(
            ProximityPresentation.DocumentRequestInfo(
                listOf(
                    ProximityPresentation.AlternativeDataElements(
                        ref("ns", "age_over_18"),
                        listOf(listOf(ref("ns", "age_in_years")), listOf(ref("ns", "birth_date"), ref("other", "x"))),
                    ),
                ),
                listOf(byteArrayOf(0xfb.toByte(), 0xff.toByte()), byteArrayOf(1)),
            ),
            info,
        )
    }

    /** A reader is a production one unless `development` is set: a configuration leaving its decisions open is `invalid_input`. */
    @Test
    fun readerIsProductionByDefault() {
        val issuerRoots = TestEnv().also { envs += it }.configuration.issuers.roots
        try {
            ProximityReader(ProximityReaderConfiguration(ProximityReaderConfiguration.IssuerTrust(issuerRoots)))
            throw AssertionError("an undecided production reader was configured")
        } catch (e: WalletException) {
            assertEquals(WalletException.Code.invalidInput, e.code)
        }
        ProximityReader(ProximityReaderConfiguration(ProximityReaderConfiguration.IssuerTrust(issuerRoots), development = Development()))
        val decided = ProximityReaderConfiguration(
            issuers = ProximityReaderConfiguration.IssuerTrust(issuerRoots, anyIssuerForAnyType = true),
            revocation = ProximityReaderConfiguration.Revocation(
                declined = listOf(ProximityReaderConfiguration.RevocationRole.ISSUER, ProximityReaderConfiguration.RevocationRole.STATUS),
            ),
        )
        // The status decision is one of a production reader's, and so is,
        // when it checks status, how old a list may be.
        val checking = decided.copy(statusCheck = ProximityReaderConfiguration.StatusCheck.CHECK)
        for (undecided in listOf(decided, checking)) {
            try {
                ProximityReader(undecided)
                throw AssertionError("a production reader without its status decisions was configured: $undecided")
            } catch (e: WalletException) {
                assertEquals(WalletException.Code.invalidInput, e.code)
            }
        }
        ProximityReader(checking.copy(status = StatusLists(maxAgeSeconds = 86_400)))
        ProximityReader(checking.copy(status = StatusLists(anyAge = true)))
    }

    @Test
    fun presentAndVerify(): Unit = runBlocking {
        val s = setup()
        val (holder, reader) = start(s)
        assertTrue(holder.qrCode.startsWith("mdoc:"))
        assertTrue(reader.signed)

        val request = awaitRequest(holder)
        assertEquals(ProximityReaderIdentity.Status.Trusted, request.reader.status)
        assertEquals("Test Reader", request.reader.name)
        assertEquals(2, request.reader.chain.size)
        // A first-edition reader sends no request information.
        assertEquals(null, request.requestInfo)
        val document = request.documents.single()
        assertEquals(DOC_TYPE, document.doctype)
        // In the request's order: the reader encodes them sorted.
        assertEquals(listOf("given_name", "family_name"), document.elements.map { it.identifier })
        assertEquals(s.mdocID, document.credentials.single().id)

        val linkable = holder.respond(0, s.mdocID, listOf(MdocPresentation.Element(NAMESPACE, "family_name")))
        assertFalse(linkable)
        val result = awaitFinal(reader.state) { it.isFinal }
        val verified = (result as? ProximityReaderSession.State.Verified)?.result ?: throw AssertionError("reader: $result")
        assertEquals(DOC_TYPE, verified.doctype)
        val claims = verified.claims[NAMESPACE]!!.jsonObject
        assertEquals("Doe", claims["family_name"]!!.jsonPrimitive.content)
        assertEquals(setOf("family_name"), claims.keys)
        assertEquals("signature", verified.deviceAuth)
        assertTrue(verified.statusList != null)
        assertTrue(reader.checksStatus)
        assertEquals("checked before the session reported it verified", MdocStatus.Valid, verified.status)
        assertTrue(verified.issuerChain.size >= 2)
        assertEquals(ProximityPresentation.State.Presented(false), awaitFinal(holder.state) { it.isFinal })

        // The reader checks the status list the MSO names, and sees a revocation.
        assertEquals(MdocStatus.Valid, reader.checkStatus())
        s.env.env.revoke()
        assertEquals(MdocStatus.Revoked, reader.checkStatus())
    }

    /** A reader that checks status never reports a revoked document verified: the session fails with `document_not_valid`. */
    @Test
    fun readerRefusesARevokedDocument(): Unit = runBlocking {
        val s = setup()
        s.env.env.revoke()
        val (holder, reader) = start(s)
        awaitRequest(holder)
        holder.respond(0, s.mdocID, listOf(MdocPresentation.Element(NAMESPACE, "family_name")))
        val result = awaitFinal(reader.state) { it.isFinal }
        val error = ((result as? ProximityReaderSession.State.Failed)?.error as? WalletException) ?: throw AssertionError("reader: $result")
        assertEquals(WalletException.Code.documentNotValid, error.code)
        assertEquals("invalid", error.protocolError)
    }

    @Test
    fun readerRequiresAStatusReference(): Unit = runBlocking {
        val s = setup(
            env = TestEnv(Mobile.startTestEnvWithoutMdocStatus()),
            statusCheck = ProximityReaderConfiguration.StatusCheck.REQUIRE_REFERENCE,
        )
        val (holder, reader) = start(s)
        assertTrue(reader.checksStatus)
        awaitRequest(holder)
        holder.respond(0, s.mdocID, listOf(MdocPresentation.Element(NAMESPACE, "family_name")))
        val result = awaitFinal(reader.state) { it.isFinal }
        val error = ((result as? ProximityReaderSession.State.Failed)?.error as? WalletException) ?: throw AssertionError("reader: $result")
        assertEquals(WalletException.Code.documentNotValid, error.code)
        assertEquals("none", error.protocolError)
    }

    /** Actual Kotlin/Go bindings and Keystore, simulated NFC APDUs and BLE messages. */
    @Test
    fun nfcHandoverAuthenticatesAndVerifies(): Unit = runBlocking {
        val s = setup()
        for (negotiated in listOf(false, true)) for (mode in ProximityBLEMode.entries) {
            val (holderEnd, readerEnd) = PipeTransport.pair()
            val created = java.util.concurrent.atomic.AtomicInteger()
            val owner = s.wallet.startNfcPresentation(timeouts, setOf(mode), negotiated) { created.incrementAndGet(); holderEnd }
            try {
                assertEquals(0, created.get())
                val hr = dev.idfoundry.oid4vcwallet.gomobile.mobile.Mobile.newNFCHandoverRequest("[\"${mode.rawValue}\"]")
                val nfc = NfcType4Reader({ checkNotNull(owner.process(it)) }, 128)
                val hs = nfc.read(hr)
                val reader = s.reader.startNfcWith(hs, if (negotiated) hr else null, DOC_TYPE,
                    mapOf(NAMESPACE to listOf("family_name")), timeouts, false, readerEnd)
                val request = awaitRequest(owner.presentation)
                assertEquals(ProximityReaderIdentity.Status.Trusted, request.reader.status)
                assertEquals(1, created.get())
                assertTrue(hs.contentEquals(nfc.read()))
                assertEquals(1, created.get())
                owner.presentation.respond(0, s.mdocID, listOf(MdocPresentation.Element(NAMESPACE, "family_name")))
                val verified = awaitFinal(reader.state) { it.isFinal } as ProximityReaderSession.State.Verified
                assertEquals("Doe", verified.result.claims[NAMESPACE]!!.jsonObject["family_name"]!!.jsonPrimitive.content)
            } finally { owner.close() }
        }
    }

    /** Combined offers authenticate through the selected transcript and one consent flow. */
    @Test
    fun combinedEngagementRoundTrips(): Unit = runBlocking {
        val s = setup()
        val mode = ProximityBLEMode.PERIPHERAL_SERVER
        for (negotiated in listOf(false, true)) for (carrier in listOf("peripheral", "central", "nfc")) for (nfcWins in listOf(false, true)) {
            val selectedMode = if (carrier == "central") ProximityBLEMode.CENTRAL_CLIENT else mode
            val nfcData = carrier == "nfc"
            val (qrHolder, qrReader) = PipeTransport.pair()
            val (nfcHolder, nfcReader) = PipeTransport.pair()
            if (nfcWins) qrHolder.peerConnects = false
            val qrCreated = CompletableDeferred<Unit>()
            val created = java.util.concurrent.atomic.AtomicInteger()
            val combined = s.wallet.startCombinedPresentation(timeouts, setOf(selectedMode), NfcEngagementOptions(negotiated, nfcData)) {
                if (created.incrementAndGet() == 1) { qrCreated.complete(Unit); qrHolder } else nfcHolder
            }
            try {
                withTimeout(10.seconds) { qrCreated.await() }
                assertTrue(combined.qrCode.startsWith("mdoc:"))
                val reader: ProximityReaderSession
                if (!nfcWins) {
                    // A static-only reader abandons TNEP, or drops out during a static Hs.
                    fun apdu(command: ByteArray): ByteArray {
                        val response = checkNotNull(combined.owner.process(command))
                        assertTrue(response.takeLast(2).toByteArray().contentEquals(nfcResponse(0x9000)))
                        return response.copyOf(response.size - 2)
                    }
                    apdu(byteArrayOf(0,0xa4.toByte(),4,0,7) + NDEF_AID + byteArrayOf(0))
                    apdu(byteArrayOf(0,0xa4.toByte(),0,0x0c,2,0xe1.toByte(),4))
                    val length = apdu(byteArrayOf(0,0xb0.toByte(),0,0,2))
                    val count = if (negotiated) ((length[0].toInt() and 255) shl 8) or (length[1].toInt() and 255) else 1
                    apdu(byteArrayOf(0,0xb0.toByte(),0,2,count.toByte()))
                    assertEquals(null, combined.selectedEngagement.value)
                    combined.owner.deactivate()
                    assertEquals(ProximityPresentation.State.WaitingForReader, combined.state.value)
                    reader = s.reader.startWith(combined.qrCode, DOC_TYPE, mapOf(NAMESPACE to listOf("family_name")), timeouts, qrReader)
                    awaitRequest(combined.owner.presentation)
                    val select = byteArrayOf(0, 0xa4.toByte(), 4, 0x0c, 7) + NDEF_AID
                    assertTrue(nfcResponse(0x6985).contentEquals(combined.owner.process(select)))
                    assertEquals(SelectedEngagement.QR, combined.selectedEngagement.value)
                    assertEquals(1, created.get())
                } else {
                    val modes = "[\"${selectedMode.rawValue}\"]"
                    val hr = if (nfcData) Mobile.newNFCHandoverRequestWithNFCData(modes,255,256) else Mobile.newNFCHandoverRequest(modes)
                    val hs = NfcType4Reader({ checkNotNull(combined.owner.process(it)) }, 128).read(hr)
                    assertEquals(if (nfcData) null else SelectedEngagement.NFC_BLE, combined.selectedEngagement.value)
                    val transport = if (nfcData) {
                        val parameters = decode<NfcDataParametersJSON>(Mobile.parseNfcDataParameters(hs))
                        NfcDataReaderTransport({ command ->
                            val response = java.util.concurrent.ArrayBlockingQueue<ByteArray>(1)
                            combined.owner.process(command) { response.offer(it) } ?: response.poll(30, java.util.concurrent.TimeUnit.SECONDS) ?: error(APDU_TIMED_OUT)
                        }, {}, 128, parameters)
                    } else nfcReader
                    reader = s.reader.startNfcWith(hs, if (negotiated) hr else null, DOC_TYPE, mapOf(NAMESPACE to listOf("family_name")), timeouts, nfcData, transport)
                    awaitRequest(combined.owner.presentation)
                    assertEquals(if (nfcData) SelectedEngagement.NFC_DATA else SelectedEngagement.NFC_BLE, combined.selectedEngagement.value)
                    assertEquals(if (nfcData) 1 else 2, created.get())
                    assertTrue("QR resources survived NFC selection", qrHolder.closed)
                }
                assertEquals(ProximityReaderIdentity.Status.Trusted, (combined.state.value as ProximityPresentation.State.RequestReceived).request.reader.status)
                combined.respond(0, s.mdocID, listOf(MdocPresentation.Element(NAMESPACE, "family_name")))
                val verified = awaitFinal(reader.state) { it.isFinal } as ProximityReaderSession.State.Verified
                assertEquals("Doe", verified.result.claims[NAMESPACE]!!.jsonObject["family_name"]!!.jsonPrimitive.content)
                // The reader can see its answer verified before the holder's
                // session records it sent: wait for that, as presentAndVerify does.
                assertTrue(awaitFinal(combined.state) { it.isFinal } is ProximityPresentation.State.Presented)
            } finally { combined.close() }
        }
    }

    @Test
    fun combinedNfcOnlyWithoutQrAndOwnerReplacement(): Unit = runBlocking {
        val s = setup()
        var previous: CombinedPresentation? = null
        var previousTransport: PipeTransport? = null
        repeat(20) { index ->
            val (holder, _) = PipeTransport.pair()
            holder.peerConnects = false
            val created = CompletableDeferred<Unit>()
            val next = s.wallet.startCombinedPresentation(timeouts, setOf(ProximityBLEMode.PERIPHERAL_SERVER), NfcEngagementOptions(index % 2 == 0, true)) { created.complete(Unit); holder }
            withTimeout(10.seconds) { created.await() }
            previous?.let {
                assertEquals(ProximityPresentation.State.Cancelled, it.state.value)
                assertTrue(checkNotNull(previousTransport).closed)
                assertTrue(nfcResponse(0x6985).contentEquals(it.owner.process(byteArrayOf(0,0xa4.toByte(),4,0x0c,7)+NDEF_AID)))
            }
            assertTrue(NfcPresentations.owner() === next.owner)
            if (index % 3 == 0) next.owner.process(byteArrayOf(0,0xa4.toByte(),4,0x0c,7)+NDEF_AID)
            previous = next
            previousTransport = holder
        }
        previous!!.close()
        assertEquals(null, NfcPresentations.owner())
        val combined = s.wallet.startCombinedPresentation(timeouts, setOf(ProximityBLEMode.PERIPHERAL_SERVER), NfcEngagementOptions(nfcData = true), true) { error("omitted QR started BLE") }
        try {
            assertEquals("", combined.qrCode)
            val hs = NfcType4Reader({ checkNotNull(combined.owner.process(it)) },128).read()
            val parameters = decode<NfcDataParametersJSON>(dev.idfoundry.oid4vcwallet.gomobile.mobile.Mobile.parseNfcDataParameters(hs))
            val transport = NfcDataReaderTransport({ command ->
                val response = java.util.concurrent.ArrayBlockingQueue<ByteArray>(1)
                combined.owner.process(command) { response.offer(it) } ?: response.poll(30, java.util.concurrent.TimeUnit.SECONDS) ?: error(APDU_TIMED_OUT)
            }, {}, 128, parameters)
            val reader = s.reader.startNfcWith(hs, null, DOC_TYPE, mapOf(NAMESPACE to listOf("family_name")), timeouts, true, transport)
            awaitRequest(combined.owner.presentation)
            combined.decline()
            assertEquals(ProximityReaderSession.State.Declined, awaitFinal(reader.state) { it.isFinal })
        } finally { combined.close() }
    }

    /** Kotlin's command kinds mirror Go's ClassifyNFCCommand. */
    @Test
    fun nfcCommandKindsMatchGo() {
        val mobile = dev.idfoundry.oid4vcwallet.gomobile.mobile.Mobile::class.java
        for ((name, kind) in listOf(
            "NFCCommandOther" to NfcCommandKind.OTHER,
            "NFCCommandSelectNDEF" to NfcCommandKind.SELECT_NDEF,
            "NFCCommandSelectData" to NfcCommandKind.SELECT_DATA,
            "NFCCommandSelectOther" to NfcCommandKind.SELECT_OTHER,
        )) assertEquals(name, mobile.getField(name).getLong(null), kind.toLong())
        assertEquals(NfcCommandKind.SELECT_NDEF.toLong(), dev.idfoundry.oid4vcwallet.gomobile.mobile.Mobile.classifyNFCCommand(byteArrayOf(0, 0xa4.toByte(), 4, 0, 7) + NDEF_AID))
    }

    /** APDUs carry the real encrypted messages end to end, without an RF field. */
    @Test
    fun nfcOnlyAuthenticatesAndVerifies(): Unit = runBlocking {
        val s = setup()
        for (negotiated in listOf(false, true)) {
        val owner = s.wallet.startNfcPresentation(timeouts, emptySet(), negotiated, true) { error("NFC-only started BLE") }
        try {
            val hr = dev.idfoundry.oid4vcwallet.gomobile.mobile.Mobile.newNFCHandoverRequestWithNFCData("[\"peripheral_server\",\"central_client\"]",255,256)
            val hs = NfcType4Reader({ checkNotNull(owner.process(it)) }, 128).read(hr)
            val parameters = decode<NfcDataParametersJSON>(dev.idfoundry.oid4vcwallet.gomobile.mobile.Mobile.parseNfcDataParameters(hs))
            val commands = java.util.Collections.synchronizedList(mutableListOf<ByteArray>())
            val exchange: (ByteArray) -> ByteArray = { command ->
                commands.add(command)
                val response = java.util.concurrent.ArrayBlockingQueue<ByteArray>(1)
                owner.process(command) { response.offer(it) } ?: response.poll(30, java.util.concurrent.TimeUnit.SECONDS) ?: error(APDU_TIMED_OUT)
            }
            val transport = NfcDataReaderTransport(exchange, {}, 128, parameters)
            val reader = s.reader.startNfcWith(hs, if (negotiated) hr else null, DOC_TYPE, mapOf(NAMESPACE to listOf("family_name")), timeouts, true, transport)
            val request = awaitRequest(owner.presentation)
            assertEquals(ProximityReaderIdentity.Status.Trusted, request.reader.status)
            owner.presentation.respond(0, s.mdocID, listOf(MdocPresentation.Element(NAMESPACE, "family_name")))
            val verified = awaitFinal(reader.state) { it.isFinal } as ProximityReaderSession.State.Verified
            assertEquals("Doe", verified.result.claims[NAMESPACE]!!.jsonObject["family_name"]!!.jsonPrimitive.content)
            // NFC has no State 0x02: the reader ends with session termination, so a holder
            // keeping the session open for another request doesn't see only a lost field.
            // The reader sends it after Verified, so wait for it: a short ENVELOPE (header, Lc,
            // DO53 (tag, length, message), Le) after the response's last GET RESPONSE.
            val last = withTimeout(10.seconds) {
                while ((commands.last()[1].toInt() and 255) != 0xc3) delay(20)
                commands.last()
            }
            val do53 = last.copyOfRange(5, 5 + (last[4].toInt() and 255))
            assertEquals(0x53, do53[0].toInt())
            assertEquals("a16673746174757314", do53.copyOfRange(2, do53.size).joinToString("") { "%02x".format(it) })
        } finally { owner.close() }
        }
    }

    @Test
    fun nfcReplacementAndStartupFailureCleanUp(): Unit = runBlocking {
        val s = setup()
        val created = java.util.concurrent.atomic.AtomicInteger()
        var previous: NfcPresentation? = null
        repeat(20) {
            val next = s.wallet.startNfcPresentation(timeouts, setOf(ProximityBLEMode.PERIPHERAL_SERVER), false) {
                created.incrementAndGet(); error("unread NFC started BLE")
            }
            previous?.let {
                assertEquals(ProximityPresentation.State.Cancelled, it.presentation.state.value)
                it.presentation.awaitClosed()
            }
            previous = next
        }
        previous!!.close()
        assertEquals(0, created.get())
        val closed = java.util.concurrent.atomic.AtomicInteger()
        val failed = s.wallet.startNfcPresentation(timeouts, setOf(ProximityBLEMode.PERIPHERAL_SERVER), false) {
            object : ProximityTransport {
                override suspend fun connect() { throw ProximityTransportException("advertising failed") }
                override suspend fun send(message: ByteArray) { error("not connected") }
                override suspend fun receive(): ByteArray = error("not connected")
                override fun close() { closed.incrementAndGet() }
            }
        }
        NfcType4Reader({ checkNotNull(failed.process(it)) }, 128).read()
        assertTrue(awaitFinal(failed.presentation.state) { it.isFinal } is ProximityPresentation.State.Failed)
        failed.close()
        assertEquals(1, closed.get())
        val recovered = s.wallet.startNfcPresentation(timeouts, setOf(ProximityBLEMode.PERIPHERAL_SERVER), false) { error("unread NFC started BLE") }
        recovered.close()
    }

    /**
     * With MAC preferred and holder keys that agree keys, the reader
     * verifies a deviceMac: from API 31, where Android Keystore agrees
     * keys; below it, the same wallet signs.
     */
    @Test
    fun deviceMacWhereKeystoreAgreesKeys(): Unit = runBlocking {
        val agreeing = AndroidKeystoreKeyStore(
            AndroidKeystoreKeyStore.Options(holderUserAuthentication = false, aliasPrefix = prefix, holderKeyAgreement = true),
        )
        val s = setup(holderKeys = agreeing, deviceAuth = WalletConfiguration.ProximityDeviceAuth.MAC_PREFERRED)
        val (holder, reader) = start(s)
        awaitRequest(holder)
        holder.respond(0, s.mdocID, listOf(MdocPresentation.Element(NAMESPACE, "family_name")))
        val result = awaitFinal(reader.state) { it.isFinal }
        val verified = (result as? ProximityReaderSession.State.Verified)?.result ?: throw AssertionError("reader: $result")
        val expected = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) "mac" else "signature"
        assertEquals(expected, verified.deviceAuth)
        assertEquals("Doe", verified.claims[NAMESPACE]!!.jsonObject["family_name"]!!.jsonPrimitive.content)
    }

    /**
     * Holder keys that require the holder for a window
     * (holderAuthenticationTimeout) answer with deviceMac, as per-use ones
     * can't. Runs only when the phone was unlocked in the last five
     * minutes: issuance's proofs and the response then sign and agree
     * without a prompt.
     */
    @Test
    fun deviceMacWithTimeBoundHolderKeys(): Unit = runBlocking {
        assumeTrue("needs API 31 for key agreement", Build.VERSION.SDK_INT >= Build.VERSION_CODES.S)
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        assumeTrue("needs a secure lock screen", context.getSystemService(KeyguardManager::class.java).isDeviceSecure)
        val timeBound = AndroidKeystoreKeyStore(
            AndroidKeystoreKeyStore.Options(aliasPrefix = prefix, holderKeyAgreement = true, holderAuthenticationTimeout = 5.minutes),
            object : HolderAuthenticator {
                override suspend fun authenticate(signature: java.security.Signature) = throw StoreException("no prompt in this test")
                override suspend fun authenticate() = throw StoreException("no prompt in this test")
            },
        )
        val s = try {
            setup(holderKeys = timeBound, deviceAuth = WalletConfiguration.ProximityDeviceAuth.MAC_PREFERRED)
        } catch (e: WalletException) {
            assumeTrue("needs the phone unlocked in the last five minutes: $e", false)
            return@runBlocking
        }
        val (holder, reader) = start(s)
        awaitRequest(holder)
        holder.respond(0, s.mdocID, listOf(MdocPresentation.Element(NAMESPACE, "family_name")))
        val verified = (awaitFinal(reader.state) { it.isFinal } as? ProximityReaderSession.State.Verified)?.result
            ?: throw AssertionError("reader: ${reader.state.value}")
        assertEquals("mac", verified.deviceAuth)
    }

    /** A wallet left at signatures signs, even with holder keys that agree keys. */
    @Test
    fun signatureByDefaultWithAgreeingKeys(): Unit = runBlocking {
        val agreeing = AndroidKeystoreKeyStore(
            AndroidKeystoreKeyStore.Options(holderUserAuthentication = false, aliasPrefix = prefix, holderKeyAgreement = true),
        )
        val s = setup(holderKeys = agreeing)
        val (holder, reader) = start(s)
        awaitRequest(holder)
        holder.respond(0, s.mdocID, listOf(MdocPresentation.Element(NAMESPACE, "family_name")))
        val verified = (awaitFinal(reader.state) { it.isFinal } as? ProximityReaderSession.State.Verified)?.result
            ?: throw AssertionError("reader: ${reader.state.value}")
        assertEquals("signature", verified.deviceAuth)
    }

    @Test
    fun declined(): Unit = runBlocking {
        val (holder, reader) = start(setup())
        awaitRequest(holder)
        holder.decline()
        assertEquals(ProximityPresentation.State.Declined, holder.state.value)
        assertEquals(ProximityReaderSession.State.Declined, awaitFinal(reader.state) { it.isFinal })
    }

    /**
     * A decline, too, leaves the transport open until the reader
     * disconnects or [ProximityPresentation]'s linger passes, so the
     * termination isn't dropped with the link. In mdoc central client
     * mode the reader then reports a decline at once, not a lost
     * connection.
     */
    @Test
    fun aDeclineWaitsForTheReaderToEnd(): Unit = runBlocking {
        val s = setup()
        val (holderEnd, readerEnd) = PipeTransport.pair()
        readerEnd.closingEndsPeer = false
        val holder = s.wallet.startProximityPresentation(timeouts, holderEnd, setOf(ProximityBLEMode.CENTRAL_CLIENT))
        val reader = s.reader.startWith(holder.qrCode, DOC_TYPE, mapOf(NAMESPACE to listOf("family_name")), timeouts, readerEnd)
        awaitRequest(holder)
        holder.decline()
        assertEquals(ProximityPresentation.State.Declined, holder.state.value)
        assertEquals(ProximityReaderSession.State.Declined, awaitFinal(reader.state) { it.isFinal })
        assertFalse("closed before the reader could end", holderEnd.closed)
        withTimeout(30.seconds) { holder.awaitClosed() }
        assertTrue(holderEnd.closed)
    }

    @Test
    fun anUnrequestedElementIsRefused(): Unit = runBlocking {
        val s = setup()
        val (holder, reader) = start(s)
        awaitRequest(holder)
        try {
            holder.respond(0, s.mdocID, listOf(MdocPresentation.Element(NAMESPACE, "portrait")))
            throw AssertionError("an unrequested element was presented")
        } catch (e: WalletException) {
            assertEquals(WalletException.Code.invalidSelection, e.code)
        }
        // The request still stands.
        assertTrue(holder.state.value is ProximityPresentation.State.RequestReceived)
        holder.respond(0, s.mdocID, listOf(MdocPresentation.Element(NAMESPACE, "given_name")))
        assertTrue(awaitFinal(reader.state) { it.isFinal } is ProximityReaderSession.State.Verified)
    }

    /** Offered both modes, a reader chooses central client mode; offered one, that one. */
    @Test
    fun bleModes(): Unit = runBlocking {
        val s = setup()
        for ((modes, chosen) in listOf(
            ProximityBLEMode.entries.toSet() to ProximityBLEMode.CENTRAL_CLIENT,
            setOf(ProximityBLEMode.CENTRAL_CLIENT) to ProximityBLEMode.CENTRAL_CLIENT,
            setOf(ProximityBLEMode.PERIPHERAL_SERVER) to ProximityBLEMode.PERIPHERAL_SERVER,
        )) {
            val (holder, reader) = start(s, modes)
            assertEquals("offered $modes", chosen, reader.mode)
            awaitRequest(holder)
            holder.cancel()
            assertEquals(ProximityPresentation.State.Cancelled, awaitFinal(holder.state) { it.isFinal })
        }
    }

    /**
     * First messages Go rejects — from devices that never saw the QR
     * code — are dropped (`reject`) without ending the session, and the
     * reader's request after them is taken, committing the transport.
     */
    @Test
    fun blindPeersDoNotEndTheSession(): Unit = runBlocking {
        val s = setup()
        val (holderEnd, readerEnd) = PipeTransport.pair()
        val junk = java.util.concurrent.ConcurrentLinkedQueue(listOf(byteArrayOf(0xA0.toByte()), byteArrayOf(0x01)))
        val rejects = java.util.concurrent.atomic.AtomicInteger()
        val commits = java.util.concurrent.atomic.AtomicInteger()
        val blind = object : ProximityTransport by holderEnd {
            override suspend fun receive(): ByteArray = junk.poll() ?: holderEnd.receive()
            override fun reject() {
                rejects.incrementAndGet()
            }
            override fun commit() {
                commits.incrementAndGet()
            }
        }
        val holder = s.wallet.startProximityPresentation(timeouts, blind, setOf(ProximityBLEMode.PERIPHERAL_SERVER))
        val reader = s.reader.startWith(holder.qrCode, DOC_TYPE, mapOf(NAMESPACE to listOf("family_name", "given_name")), timeouts, readerEnd)
        awaitRequest(holder)
        assertEquals(2, rejects.get())
        assertTrue(commits.get() >= 1)
        holder.cancel()
        reader.cancel()
    }

    /** A response the transport can't deliver fails the session as a lost connection, and `respond` throws that. */
    @Test
    fun anUndeliveredResponseFailsTheSession(): Unit = runBlocking {
        val s = setup()
        val (holderEnd, readerEnd) = PipeTransport.pair()
        val lost = java.util.concurrent.atomic.AtomicBoolean()
        val losing = object : ProximityTransport by holderEnd {
            override suspend fun send(message: ByteArray) {
                if (lost.get()) throw ProximityTransportException("a notification wasn't confirmed")
                holderEnd.send(message)
            }
        }
        val holder = s.wallet.startProximityPresentation(timeouts, losing, setOf(ProximityBLEMode.PERIPHERAL_SERVER))
        val reader = s.reader.startWith(holder.qrCode, DOC_TYPE, mapOf(NAMESPACE to listOf("family_name", "given_name")), timeouts, readerEnd)
        awaitRequest(holder)
        lost.set(true)
        try {
            holder.respond(0, s.mdocID, listOf(MdocPresentation.Element(NAMESPACE, "family_name")))
            throw AssertionError("an undelivered response was reported presented")
        } catch (e: ProximityException) {
            assertEquals(ProximityException.Reason.ConnectionLost, e.reason)
        }
        val error = (holder.state.value as? ProximityPresentation.State.Failed)?.error as? ProximityException
            ?: throw AssertionError("holder: ${holder.state.value}")
        assertEquals(ProximityException.Reason.ConnectionLost, error.reason)
        reader.cancel()
    }

    /** Cancelling the caller of `respond` while the response is being sent ends the session: the reader may hold part of it. */
    @Test
    fun cancellingRespondMidSendEndsTheSession(): Unit = runBlocking {
        val s = setup()
        val (holderEnd, readerEnd) = PipeTransport.pair()
        val stall = java.util.concurrent.atomic.AtomicBoolean()
        val sending = CompletableDeferred<Unit>()
        val stalling = object : ProximityTransport by holderEnd {
            override suspend fun send(message: ByteArray) {
                if (stall.get()) {
                    sending.complete(Unit)
                    awaitCancellation()
                }
                holderEnd.send(message)
            }
        }
        val holder = s.wallet.startProximityPresentation(timeouts, stalling, setOf(ProximityBLEMode.PERIPHERAL_SERVER))
        val reader = s.reader.startWith(holder.qrCode, DOC_TYPE, mapOf(NAMESPACE to listOf("family_name", "given_name")), timeouts, readerEnd)
        awaitRequest(holder)
        stall.set(true)
        val responding = launch(Dispatchers.Default) {
            holder.respond(0, s.mdocID, listOf(MdocPresentation.Element(NAMESPACE, "family_name")))
        }
        sending.await()
        responding.cancelAndJoin()
        assertEquals(ProximityPresentation.State.Cancelled, holder.state.value)
        reader.cancel()
    }

    /** Cancelling the caller of `respond` before anything is sent leaves the request standing. */
    @Test
    fun cancellingRespondBeforeSendingKeepsTheRequest(): Unit = runBlocking {
        val s = setup()
        val (holder, reader) = start(s)
        awaitRequest(holder)
        val responding = launch(Dispatchers.Default) {
            // Cancelled before the call into Go can return.
            currentCoroutineContext().cancel()
            holder.respond(0, s.mdocID, listOf(MdocPresentation.Element(NAMESPACE, "family_name")))
        }
        responding.join()
        assertTrue(responding.isCancelled)
        assertTrue(holder.state.value is ProximityPresentation.State.RequestReceived)
        holder.decline()
        assertEquals(ProximityPresentation.State.Declined, holder.state.value)
        reader.cancel()
    }

    /**
     * Cancelling the caller of `respond` as Go's respond returns ends the
     * session, though nothing was sent: Go's session is over, so the
     * request can't stand.
     */
    @Test
    fun cancellingRespondAsTheResponseIsBuiltEndsTheSession(): Unit = runBlocking {
        // The holder key cancels the caller as it signs, then signs: Go
        // checks its context only before each document, so with one
        // document its respond returns the response, and the cancellation
        // reaches respond only once it has.
        val responding = CompletableDeferred<Job>()
        val arm = java.util.concurrent.atomic.AtomicBoolean()
        val cancelling = object : KeyStore by keys {
            override fun sign(id: String, digest: ByteArray): ByteArray {
                if (arm.getAndSet(false)) runBlocking { responding.await().cancel() }
                return keys.sign(id, digest)
            }
        }
        val s = setup(holderKeys = cancelling)
        val (holder, reader) = start(s)
        awaitRequest(holder)
        arm.set(true)
        val job = launch(Dispatchers.Default, start = CoroutineStart.LAZY) {
            holder.respond(0, s.mdocID, listOf(MdocPresentation.Element(NAMESPACE, "family_name")))
        }
        responding.complete(job)
        job.join()
        assertTrue(job.isCancelled)
        assertEquals(ProximityPresentation.State.Cancelled, holder.state.value)
        reader.cancel()
    }

    /**
     * A cancellation from inside the transport's send, its caller still
     * active (a timeout of the transport's own, say), fails the session
     * rather than reporting the caller cancelled.
     */
    @Test
    fun aCancellationInsideSendFailsTheSession(): Unit = runBlocking {
        val s = setup()
        val (holderEnd, readerEnd) = PipeTransport.pair()
        val stray = java.util.concurrent.atomic.AtomicBoolean()
        val timingOut = object : ProximityTransport by holderEnd {
            override suspend fun send(message: ByteArray) {
                if (stray.get()) withTimeout(1) { awaitCancellation() }
                holderEnd.send(message)
            }
        }
        val holder = s.wallet.startProximityPresentation(timeouts, timingOut, setOf(ProximityBLEMode.PERIPHERAL_SERVER))
        val reader = s.reader.startWith(holder.qrCode, DOC_TYPE, mapOf(NAMESPACE to listOf("family_name", "given_name")), timeouts, readerEnd)
        awaitRequest(holder)
        stray.set(true)
        val thrown = runCatching { holder.respond(0, s.mdocID, listOf(MdocPresentation.Element(NAMESPACE, "family_name"))) }.exceptionOrNull()
        assertTrue("respond threw $thrown", thrown is ProximityException && thrown.reason == ProximityException.Reason.TimedOut)
        val state = holder.state.value
        assertTrue("state $state", state is ProximityPresentation.State.Failed && state.error === thrown)
        reader.cancel()
    }

    /**
     * Cancelling the caller of `respond` while the holder key waits to
     * sign ends that wait (the key store's cancelKeyUse), and Go's respond
     * returns cancelled with nothing built: the request stands.
     */
    @Test
    fun cancellingRespondWhileTheKeySignsKeepsTheRequest(): Unit = runBlocking {
        val signing = CompletableDeferred<Unit>()
        val released = java.util.concurrent.CountDownLatch(1)
        val arm = java.util.concurrent.atomic.AtomicBoolean()
        val waiting = object : KeyStore by keys {
            override fun sign(id: String, digest: ByteArray): ByteArray {
                if (!arm.getAndSet(false)) return keys.sign(id, digest)
                signing.complete(Unit)
                // As a prompt does, until cancelKeyUse dismisses it.
                released.await()
                throw IllegalStateException("the holder prompt was dismissed")
            }

            override fun cancelKeyUse(id: String) {
                released.countDown()
            }
        }
        val s = setup(holderKeys = waiting)
        val (holder, reader) = start(s)
        awaitRequest(holder)
        arm.set(true)
        val responding = launch(Dispatchers.Default) {
            holder.respond(0, s.mdocID, listOf(MdocPresentation.Element(NAMESPACE, "family_name")))
        }
        signing.await()
        responding.cancelAndJoin()
        assertTrue(responding.isCancelled)
        assertTrue("state ${holder.state.value}", holder.state.value is ProximityPresentation.State.RequestReceived)
        holder.decline()
        assertEquals(ProximityPresentation.State.Declined, holder.state.value)
        reader.cancel()
    }

    /**
     * The reader ending the session while the holder key signs: Go, busy
     * with respond, classifies its termination only afterwards, as
     * "session closed", so the message's arrival is what tells. Nothing
     * is sent, respond throws, and the session ends as ReaderEnded, not
     * as Failed.
     */
    @Test
    fun readerEndingWhileTheKeySignsEndsAsReaderEnded(): Unit = runBlocking {
        val signing = CompletableDeferred<Unit>()
        val released = java.util.concurrent.CountDownLatch(1)
        val arm = java.util.concurrent.atomic.AtomicBoolean()
        val waiting = object : KeyStore by keys {
            override fun sign(id: String, digest: ByteArray): ByteArray {
                if (arm.getAndSet(false)) {
                    signing.complete(Unit)
                    // As a prompt does, until the holder answers.
                    released.await()
                }
                return keys.sign(id, digest)
            }
        }
        val s = setup(holderKeys = waiting)
        val (holderEnd, readerEnd) = PipeTransport.pair()
        val holder = s.wallet.startProximityPresentation(timeouts, holderEnd)
        val reader = s.reader.startWith(holder.qrCode, DOC_TYPE, mapOf(NAMESPACE to listOf("family_name", "given_name")), timeouts, readerEnd)
        awaitRequest(holder)
        arm.set(true)
        val responding = async(Dispatchers.Default) {
            runCatching { holder.respond(0, s.mdocID, listOf(MdocPresentation.Element(NAMESPACE, "family_name"))) }
        }
        signing.await()
        reader.cancel()
        assertEquals(ProximityReaderSession.State.Cancelled, awaitFinal(reader.state) { it.isFinal })
        // The termination reached the holder's loop, which hands it to Go
        // once respond lets go of Go's session. The loop records the
        // arrival a step after the transport hands the message over: a
        // key that signed within that step would have respond send.
        withTimeout(10.seconds) { while (!holder.readerEndedWhileResponding) delay(5) }
        released.countDown()
        val thrown = responding.await().exceptionOrNull()
        assertTrue("respond threw $thrown", thrown is ProximityException && thrown.reason == ProximityException.Reason.ConnectionLost)
        assertEquals(ProximityPresentation.State.ReaderEnded, awaitFinal(holder.state) { it.isFinal })
    }

    /**
     * A reader's termination right after the response (the NFC data
     * retrieval reader always answers with one; a BLE reader may), before
     * respond has recorded the response sent: the session ends as
     * Presented, not as Failed on a message Go, its session over, can't
     * classify.
     */
    @Test
    fun readerEndingRightAfterTheResponseLeavesItPresented(): Unit = runBlocking {
        val s = setup()
        val (holderEnd, readerEnd) = PipeTransport.pair()
        // The reader's end stays open after it finishes, so the holder
        // reads its termination rather than a disconnection.
        readerEnd.closingEndsPeer = false
        val watched = WatchedTransport(holderEnd)
        val holder = s.wallet.startProximityPresentation(timeouts, watched)
        val reader = s.reader.startWith(holder.qrCode, DOC_TYPE, mapOf(NAMESPACE to listOf("family_name", "given_name")), timeouts, readerEnd)
        awaitRequest(holder)
        watched.drainReceived()
        val hold = CompletableDeferred<Unit>()
        watched.holdSends = hold
        val responding = async(Dispatchers.Default) {
            holder.respond(0, s.mdocID, listOf(MdocPresentation.Element(NAMESPACE, "family_name")))
        }
        // The reader verifies the response, and its termination (a
        // SessionData of status 20 alone) reaches the holder while respond
        // still waits for its send to return.
        val verified = awaitFinal(reader.state) { it.isFinal }
        assertTrue("reader: $verified", verified is ProximityReaderSession.State.Verified)
        readerEnd.send(SESSION_TERMINATION)
        withTimeout(10.seconds) { watched.received.receive() }
        // Time for the holder's loop to hand the termination to Go.
        delay(200)
        hold.complete(Unit)
        responding.await()
        assertTrue("holder: ${holder.state.value}", awaitFinal(holder.state) { it.isFinal } is ProximityPresentation.State.Presented)
    }

    @Test
    fun readerCancels(): Unit = runBlocking {
        val (holder, reader) = start(setup())
        awaitRequest(holder)
        reader.cancel()
        assertEquals(ProximityReaderSession.State.Cancelled, awaitFinal(reader.state) { it.isFinal })
        assertEquals(ProximityPresentation.State.ReaderEnded, awaitFinal(holder.state) { it.isFinal })
    }

    @Test
    fun unsignedReaderShownAsUnauthenticated(): Unit = runBlocking {
        val (holder, reader) = start(setup(signed = false))
        assertFalse(reader.signed)
        val request = awaitRequest(holder)
        assertEquals(ProximityReaderIdentity.Status.Unauthenticated, request.reader.status)
        assertEquals("", request.reader.name)
        holder.cancel()
        assertEquals(ProximityPresentation.State.Cancelled, awaitFinal(holder.state) { it.isFinal })
    }

    @Test
    fun untrustedReaderRefusedWhenRequired(): Unit = runBlocking {
        val (holder, reader) = start(setup(signed = false, requireTrusted = true))
        val final = awaitFinal(holder.state) { it.isFinal }
        val error = (final as? ProximityPresentation.State.Failed)?.error as? WalletException ?: throw AssertionError("holder: $final")
        assertEquals(WalletException.Code.untrustedVerifier, error.code)
        assertEquals(ProximityReaderSession.State.Declined, awaitFinal(reader.state) { it.isFinal })
    }

    @Test
    fun noReaderTimesOut(): Unit = runBlocking {
        val s = setup()
        val (holderEnd, _) = PipeTransport.pair()
        holderEnd.peerConnects = false
        val holder = s.wallet.startProximityPresentation(ProximityTimeouts(connect = 1.seconds), holderEnd)
        val final = awaitFinal(holder.state) { it.isFinal }
        val error = (final as? ProximityPresentation.State.Failed)?.error as? ProximityException ?: throw AssertionError("holder: $final")
        assertEquals(ProximityException.Reason.TimedOut, error.reason)
    }

    private companion object {
        const val DOC_TYPE = "org.example.test.1"
        const val NAMESPACE = "org.example.test.1"
        const val APDU_TIMED_OUT = "APDU timed out"
        /** SessionData carrying status 20 alone, as a reader ends a session (CBOR `{"status": 20}`). */
        val SESSION_TERMINATION = byteArrayOf(0xa1.toByte(), 0x66, 0x73, 0x74, 0x61, 0x74, 0x75, 0x73, 0x14)
        /** The Type 4 Tag NDEF application's AID. */
        val NDEF_AID = byteArrayOf(0xd2.toByte(), 0x76, 0, 0, 0x85.toByte(), 1, 1)
    }
}
