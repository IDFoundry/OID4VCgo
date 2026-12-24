package dev.idfoundry.oid4vcgo.demowallet

import android.app.Activity
import android.app.Application
import android.app.KeyguardManager
import android.content.pm.ApplicationInfo
import android.content.Context
import android.content.Intent
import android.hardware.biometrics.BiometricManager.Authenticators
import android.hardware.biometrics.BiometricPrompt
import android.net.Uri
import android.os.Build
import android.os.CancellationSignal
import android.util.Log
import androidx.activity.ComponentActivity
import androidx.activity.result.ActivityResultLauncher
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import dev.idfoundry.oid4vcwallet.AndroidKeystoreKeyStore
import dev.idfoundry.oid4vcwallet.CRLRefreshResult
import dev.idfoundry.oid4vcwallet.CredentialDetail
import dev.idfoundry.oid4vcwallet.CredentialSummary
import dev.idfoundry.oid4vcwallet.DeferredCredential
import dev.idfoundry.oid4vcwallet.DeferredStatus
import dev.idfoundry.oid4vcwallet.DigitalCredentials
import dev.idfoundry.oid4vcwallet.FileCredentialStore
import dev.idfoundry.oid4vcwallet.Issuance
import dev.idfoundry.oid4vcwallet.MdocPresentation
import dev.idfoundry.oid4vcwallet.ProximityException
import dev.idfoundry.oid4vcwallet.ProximityPresentation
import dev.idfoundry.oid4vcwallet.NfcEngagementOptions
import dev.idfoundry.oid4vcwallet.ProximityReader
import dev.idfoundry.oid4vcwallet.Development
import dev.idfoundry.oid4vcwallet.ProximityReaderConfiguration
import dev.idfoundry.oid4vcwallet.ProximityBLEMode
import dev.idfoundry.oid4vcwallet.ProximityReaderSession
import dev.idfoundry.oid4vcwallet.OID4VC
import dev.idfoundry.oid4vcwallet.Offer
import dev.idfoundry.oid4vcwallet.Presentation
import dev.idfoundry.oid4vcwallet.Selection
import dev.idfoundry.oid4vcwallet.StatusLists
import dev.idfoundry.oid4vcwallet.Wallet
import dev.idfoundry.oid4vcwallet.WalletConfiguration
import dev.idfoundry.oid4vcwallet.WalletException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.serialization.json.JsonElement
import java.lang.ref.WeakReference
import java.time.Instant
import kotlin.coroutines.resume

/**
 * The demo wallet's state: the wallet, what it holds, and the issuance
 * or presentation in progress.
 */
class WalletModel(application: Application) : AndroidViewModel(application) {
    sealed interface Phase {
        data object Idle : Phase
        data object Offered : Phase
        data object Receiving : Phase
        data class Done(val text: String) : Phase
        data class Failed(val text: String) : Phase

        /** A presentation request from a verifier the wallet doesn't trust was refused unopened. */
        data object UntrustedVerifier : Phase
    }

    var credentials by mutableStateOf<List<CredentialSummary>>(emptyList())
        private set

    /** Each held credential's claims, by ID: to group the credentials by whose they are. */
    val claims = mutableStateMapOf<String, JsonElement>()
    var configured by mutableStateOf(false)
        private set

    /** Why the wallet can't run on this device, when it can't. */
    var unavailable by mutableStateOf<String?>(null)
        private set
    var offer by mutableStateOf<Offer?>(null)
        private set
    var phase by mutableStateOf<Phase>(Phase.Idle)
    var pin by mutableStateOf("")

    /** Something to tell the holder that isn't a receive's or presentation's outcome. */
    var notice by mutableStateOf<String?>(null)

    /** A link another app opened the wallet with, held until the holder chooses to open it. */
    var linkToConfirm by mutableStateOf<Uri?>(null)

    /** Which copy of a credential a presentation uses, as chosen in the app's settings. */
    var copyPolicy by mutableStateOf(WalletConfiguration.CopyPolicy.PER_PRESENTATION)
        private set

    /** The BLE modes presenting in person offers, as chosen in the app's settings: both by default. */
    var bleModes by mutableStateOf(ProximityBLEMode.entries.toSet())
        private set

    private var wallet: Wallet? = null
    private var keys: AndroidKeystoreKeyStore? = null
    private var config: DemoConfiguration? = null
    private var issuance: Issuance? = null
    private val prefs = application.getSharedPreferences("demo", Context.MODE_PRIVATE)

    init {
        // The demo runs development configurations (a loopback or tunnelled
        // issuer); only a debuggable build may.
        OID4VC.allowDevelopment(application)
        prefs.getStringSet(BLE_MODES, null)?.let { saved ->
            ProximityBLEMode.entries.filter { it.name in saved }.toSet().takeIf { it.isNotEmpty() }?.let { bleModes = it }
        }
    }

    /** Chooses the BLE modes presenting in person offers, from the next session. */
    fun chooseBLEModes(modes: Set<ProximityBLEMode>) {
        if (modes.isEmpty()) return
        bleModes = modes
        prefs.edit().putStringSet(BLE_MODES, modes.map { it.name }.toSet()).commit()
    }

    /** This model's activity: the holder confirms a presentation in it. */
    private var activity = WeakReference<Activity>(null)

    fun attach(activity: Activity) {
        this.activity = WeakReference(activity)
    }

    /**
     * Configures the wallet from the launch intent, once, and resumes what
     * it holds. As a Credential Manager provider (GetCredentialActivity),
     * it only answers the request: the launch work — the orphaned-key
     * sweep above all, which would take the keys of an issuance the app
     * has in progress — is the app's.
     */
    fun start(intent: Intent?, provider: Boolean = false) {
        if (configured || unavailable != null) return
        val context = getApplication<Application>()
        val loaded = DemoConfiguration.load(context, intent) ?: return
        // Without a screen lock, holder keys would present with no one
        // there to agree: don't run.
        if (!context.getSystemService(KeyguardManager::class.java).isDeviceSecure) {
            unavailable = "Set a screen lock to use this wallet: presenting a credential needs your fingerprint or screen lock."
            return
        }
        val config = DevelopmentTLS.install(context, loaded)
        keys = sharedKeys
        this.config = config
        val reset = intent?.getBooleanExtra("reset", false) == true
        if (reset) {
            prefs.edit().remove(COPY_POLICY).remove(BLE_MODES).remove(ENGAGEMENT).apply()
            bleModes = ProximityBLEMode.entries.toSet()
            inPersonEngagement = InPersonEngagement.QR
        }
        copyPolicy = prefs.getString(COPY_POLICY, null)?.let { saved ->
            WalletConfiguration.CopyPolicy.entries.firstOrNull { it.name == saved }
        } ?: config.wallet.presentation.copyPolicy
        try {
            wallet = makeWallet()
            configured = true
        } catch (e: Exception) {
            phase = Phase.Failed(describe(e))
            return
        }
        if (OID4VC.isTestBuild) notice = "This build links the test Go library, with its in-process test issuer: never ship it."
        if (provider) return
        viewModelScope.launch {
            if (reset) deleteAll()
            // At launch, before any issuance: delete keys left by one the
            // app quit in the middle of.
            runCatching { wallet?.sweepOrphanedKeys(keys!!) }
            // The revocation lists first: receiving, checking status,
            // presenting and reading check certificates against them. Each
            // status is checked below.
            refreshCRLs(recheck = false)
            resumeDeferred()
            refresh()
            checkAllStatuses()
            refreshUsedUp()
            intent?.getStringExtra("offer")?.let { open(Uri.parse(it)) }
            intent?.getStringExtra("request")?.let { open(Uri.parse(it)) }
        }
    }

    private fun makeWallet(): Wallet {
        val config = config ?: throw IllegalStateException("not configured")
        return sharedWallet(config, copyPolicy) {
            val make = { crls: String ->
                Wallet(
                    config.wallet.let { it.copy(presentation = it.presentation.copy(copyPolicy = copyPolicy), revocation = it.revocation.copy(crls = crls)) }, keys!!,
                    FileCredentialStore.standard(getApplication()),
                    config.providerURL?.let { HTTPWalletProvider(it, keys!!, DevelopmentTLS.socketFactory(getApplication(), config)) },
                )
            }
            // With the revocation lists last fetched (DemoConfiguration.CRLS).
            val saved = prefs.getString(DemoConfiguration.CRLS, null)?.takeIf { it.isNotEmpty() && config.wallet.revocation.roles.isNotEmpty() }
            if (saved == null) {
                make(config.wallet.revocation.crls)
            } else {
                try {
                    make(saved)
                } catch (e: WalletException) {
                    if (e.code != WalletException.Code.invalidInput) throw e
                    // Saved lists the wallet refuses: start without them,
                    // and the next refresh fetches them again.
                    prefs.edit().remove(DemoConfiguration.CRLS).apply()
                    make(config.wallet.revocation.crls)
                }
            }
        }
    }

    /** Switches the copy policy, rebuilding the wallet over the same keys and credentials. */
    fun chooseCopyPolicy(policy: WalletConfiguration.CopyPolicy) {
        if (policy == copyPolicy || presentation != null) return
        copyPolicy = policy
        // At once, not apply()'s later write: the app may be stopped
        // right after (a UI test relaunching it did).
        prefs.edit().putString(COPY_POLICY, policy.name).commit()
        try {
            wallet = makeWallet()
        } catch (e: Exception) {
            phase = Phase.Failed(describe(e))
        }
    }

    /** Deletes every credential and pending deferred credential, with their keys (the `reset` extra, for UI tests). */
    private suspend fun deleteAll() {
        val wallet = wallet ?: return
        runCatching { wallet.credentials() }.getOrDefault(emptyList()).forEach { runCatching { wallet.deleteCredential(it.id) } }
        runCatching { wallet.deferredCredentials() }.getOrDefault(emptyList()).forEach { runCatching { wallet.abandonDeferred(it.id) } }
    }

    /** The redirect URI's scheme, which the authorization's redirect comes back on. */
    val callbackScheme: String get() = config?.wallet?.callbackScheme.orEmpty()

    /** Whether a receive or a presentation is in progress: a link that arrives then is refused. */
    private val busy: Boolean get() = phase == Phase.Offered || phase == Phase.Receiving || requestPhase != RequestPhase.IDLE

    /** Opens a link from another app: an issuer's redirect at once, an offer or a request once the holder confirms. */
    fun openFromOutside(uri: Uri) {
        when {
            uri.scheme.equals("mdoc", ignoreCase = true) ->
                if (readerAvailable) engagementToRead = uri.toString() else notice = "This wallet has no reader in its configuration."
            isWalletLink(uri) -> linkToConfirm = uri
            else -> open(uri)
        }
    }

    fun confirmLink() {
        val uri = linkToConfirm ?: return
        linkToConfirm = null
        open(uri)
    }

    /** Whether the authorization in progress is waiting for this redirect: then it isn't a relaunch's. */
    var awaitingRedirect: ((Uri) -> Boolean)? = null

    fun open(uri: Uri) {
        // The issuer's redirect, arriving after the app was killed while
        // the holder was at the issuer's pages, completes the issuance it
        // began.
        if (uri.scheme == callbackScheme && callbackScheme.isNotEmpty()) {
            if (awaitingRedirect?.invoke(uri) == true) return
            if (issuance == null) viewModelScope.launch { resume(uri.toString()) }
            return
        }
        if (!isWalletLink(uri)) return
        if (busy) {
            notice = "Finish or cancel the current request before opening another."
            return
        }
        notice = null
        viewModelScope.launch {
            if (isRequest(uri)) startPresentation(uri.toString()) else start(offer = uri.toString())
        }
    }

    // Presentation

    enum class RequestPhase { IDLE, SHOWN, SHARING }

    var presentation by mutableStateOf<Presentation?>(null)
        private set
    var disclosures by mutableStateOf<List<Presentation.Disclosure>>(emptyList())
        private set
    var requestPhase by mutableStateOf(RequestPhase.IDLE)
        private set

    /** The holder's choice: for each query, the credentials to answer it. */
    var selected by mutableStateOf<Selection>(emptyMap())
        private set

    /** The selection [disclosures] was computed for: Share sends only a selection the holder has seen previewed. */
    private var previewed by mutableStateOf<Selection?>(null)

    /** Why the selection couldn't be previewed, if it couldn't. */
    var previewError by mutableStateOf<String?>(null)
        private set

    /** Each candidate credential's claims, by ID: to say whose it is, and show the values sharing it discloses. */
    val candidateClaims = mutableStateMapOf<String, JsonElement>()

    /** Whether Share would send exactly what "Will share" shows. */
    val canShare: Boolean get() = selected.isNotEmpty() && previewed == selected && previewError == null && requestPhase == RequestPhase.SHOWN

    /**
     * Where a Digital Credentials API presentation's answer goes: the
     * response's data for the platform, or null when there's none to
     * give (the request couldn't be opened, or answering failed).
     */
    private var dcapiAnswer: ((String?) -> Unit)? = null

    /**
     * Opens an OpenID4VP request Credential Manager handed over for the
     * consent screen, starting from the credential the holder chose in
     * the system's chooser; [answer] gets the response's data once the
     * holder shares or declines.
     */
    fun startDCAPI(request: DigitalCredentials.Request, answer: (String?) -> Unit) {
        dcapiAnswer = answer
        viewModelScope.launch {
            val wallet = wallet ?: return@launch answerDCAPI(null)
            open { request.startPresentation(wallet) }
            val p = presentation ?: return@launch answerDCAPI(null)
            // The holder already chose in the system's chooser: start from that.
            request.selectedCredentialID?.let { id ->
                val query = p.queries.firstOrNull { q -> q.credentials.any { it.id == id } } ?: return@let
                selected = mapOf(query.queryID to listOf(id))
                updatePreview()
            }
        }
    }

    /**
     * Tells Credential Manager which credentials the wallet can present
     * over the Digital Credentials API, so Chrome offers the app when a
     * page asks for one. The counterpart of the iOS demo's
     * DocumentRegistrations.
     */
    private suspend fun registerDigitalCredentials(wallet: Wallet) {
        try {
            val n = DigitalCredentials.register(getApplication(), wallet)
            Log.i("DemoWallet", "registered $n credential(s) with Credential Manager")
        } catch (e: WalletException) {
            Log.w("DemoWallet", "listing credentials to register: $e")
        } catch (e: Exception) {
            // No Play services, or Credential Manager without the
            // registry: Chrome won't offer the app, and nothing else
            // changes.
            Log.w("DemoWallet", "registering credentials with Credential Manager: $e")
        }
    }

    private fun answerDCAPI(data: String?) {
        dcapiAnswer?.invoke(data)
        dcapiAnswer = null
    }

    /** Fetches and verifies a presentation request, and preselects what the wallet would choose itself. */
    private suspend fun startPresentation(link: String) {
        val wallet = wallet ?: return
        open { wallet.startPresentation(link) }
    }

    /** Opens the presentation [start] begins, for the consent screen. */
    private suspend fun open(start: suspend () -> Presentation) {
        val wallet = wallet ?: return
        try {
            val p = start()
            candidateClaims.clear()
            for (c in p.queries.flatMap { it.credentials }) {
                if (c.id !in candidateClaims) runCatching { wallet.credential(c.id).claims }.getOrNull()?.let { candidateClaims[c.id] = it }
            }
            presentation = p
            selected = runCatching { p.defaultSelection() }.getOrDefault(emptyMap())
            requestPhase = RequestPhase.SHOWN
            updatePreview()
        } catch (e: WalletException) {
            phase = if (e.code == WalletException.Code.untrustedVerifier) Phase.UntrustedVerifier else Phase.Failed(describe(e))
        }
    }

    fun isSelected(id: String, queryID: String): Boolean = selected[queryID]?.contains(id) ?: false

    /**
     * Chooses credential [id] to answer [query], or unchooses it. A query
     * takes one credential unless it asks for several (DCQL `multiple`):
     * then choosing one unchooses its others.
     */
    fun toggle(id: String, query: Presentation.Query) {
        var chosen = selected[query.queryID].orEmpty()
        chosen = if (id in chosen) chosen - id else if (query.multiple) chosen + id else listOf(id)
        selected = if (chosen.isEmpty()) selected - query.queryID else selected + (query.queryID to chosen)
        viewModelScope.launch { updatePreview() }
    }

    private suspend fun updatePreview() {
        val selection = selected
        previewed = null
        previewError = null
        val p = presentation
        if (p == null || selection.isEmpty()) {
            disclosures = emptyList()
            return
        }
        try {
            val result = p.preview(selection)
            // A newer selection's preview supersedes this one.
            if (selection != selected) return
            disclosures = result
            previewed = selection
        } catch (e: WalletException) {
            if (selection != selected) return
            disclosures = emptyList()
            previewError = describe(e)
        }
    }

    /** Shares the selected credentials once the holder confirms with their fingerprint, face or screen lock: holder keys sign now. */
    fun share(openBrowser: (Uri) -> Unit) = viewModelScope.launch {
        val p = presentation ?: return@launch
        val selection = previewed ?: return@launch
        if (!canShare) return@launch
        // A cancelled prompt leaves the request standing.
        if (!confirmHolder("Share your credentials with ${verifierName(p)}.")) return@launch
        requestPhase = RequestPhase.SHARING
        try {
            val presented = p.respond(selection)
            phase = Phase.Done("Shared with ${verifierName(p)}")
            endPresentation()
            presented.dcapiResponse?.let { answerDCAPI(it) }
            // A copy of each shared credential is used up.
            refresh()
            refreshUsedUp()
            presented.redirectURI?.let(Uri::parse)?.takeIf { it.scheme == "https" }?.let(openBrowser)
        } catch (e: WalletException) {
            phase = Phase.Failed(describe(e))
            endPresentation()
            answerDCAPI(null)
            refresh()
        }
    }

    /** Who's asking, in words: the Verifier's name, or a DC API request's origin. */
    fun verifierName(p: Presentation): String = p.verifier.name.ifEmpty { p.verifier.origin?.let(Credentials::host) ?: "the verifier" }

    fun decline(openBrowser: (Uri) -> Unit) = viewModelScope.launch {
        val p = presentation ?: return@launch
        try {
            val presented = p.decline()
            phase = Phase.Done("Declined ${verifierName(p)}")
            endPresentation()
            presented.dcapiResponse?.let { answerDCAPI(it) }
            presented.redirectURI?.let(Uri::parse)?.takeIf { it.scheme == "https" }?.let(openBrowser)
        } catch (e: WalletException) {
            phase = Phase.Failed(describe(e))
            endPresentation()
            answerDCAPI(null)
        }
    }

    private fun endPresentation() {
        presentation = null
        disclosures = emptyList()
        selected = emptyMap()
        previewed = null
        previewError = null
        candidateClaims.clear()
        requestPhase = RequestPhase.IDLE
    }

    // Issuance

    private suspend fun start(offer: String) {
        val wallet = wallet ?: return
        closeIssuance()
        offerError = null
        try {
            val s = wallet.startIssuance(offer)
            issuance = s
            this.offer = s.offer
            pin = ""
            phase = Phase.Offered
        } catch (e: WalletException) {
            phase = Phase.Failed(describe(e))
        }
    }

    /** Why the last attempt to receive failed, when trying again may work: shown on the offer, which stays open. */
    var offerError by mutableStateOf<String?>(null)
        private set

    /** Whether the issuance has its access token: a retry then only requests the credentials. */
    private var authorized = false
    private var receiveJob: Job? = null

    /** The holder closed the issuer's page: the offer stays. */
    class AuthorizationCancelled : Exception("the holder closed the issuer's page")

    /**
     * A redirect that arrived as a link didn't complete the
     * authorization. Any app on the device can send one, and walletflow
     * refuses one that isn't this authorization's: the offer stays open
     * to try again rather than ending.
     */
    private class LinkRedirectRefused(val refusal: WalletException) : Exception(refusal)

    /** Starts receiving, as a job Cancel can stop; [authorize] opens the issuer's page and returns the redirect. */
    fun startReceive(authorize: suspend (String) -> AuthorizationRedirect) {
        receiveJob = viewModelScope.launch { receive(authorize) }
    }

    /**
     * Receives the offered credentials. A failure that trying again may
     * fix (the network, a wrong PIN) keeps the offer open to try again,
     * as does a refused redirect that arrived as a link; any other ends
     * it.
     */
    private suspend fun receive(authorize: suspend (String) -> AuthorizationRedirect) {
        val issuance = issuance ?: return
        val offer = offer ?: return
        phase = Phase.Receiving
        offerError = null
        try {
            if (!authorized) {
                if (offer.grant == Offer.Grant.PRE_AUTHORIZED_CODE) {
                    issuance.redeemPreAuthorizedCode(pin)
                } else {
                    // After a failed completeAuthorization this starts the
                    // authorization over, as it must.
                    val url = issuance.beginAuthorization()
                    val redirect = authorize(url)
                    try {
                        issuance.completeAuthorization(redirect.uri)
                    } catch (e: WalletException) {
                        if (redirect.fromLink) throw LinkRedirectRefused(e) else throw e
                    }
                }
                authorized = true
            }
            requestCredentials(issuance)
        } catch (e: CancellationException) {
            if (phase == Phase.Receiving) phase = Phase.Offered
            throw e
        } catch (e: AuthorizationCancelled) {
            phase = Phase.Offered
        } catch (e: LinkRedirectRefused) {
            phase = Phase.Offered
            offerError = describe(e.refusal)
        } catch (e: WalletException) {
            if (e.isRetryable) {
                phase = Phase.Offered
                offerError = describe(e)
                if (e.protocolError == "invalid_grant") pin = ""
                // Anything deferred before the failure is pending already.
                resumeDeferred()
            } else {
                phase = Phase.Failed(describe(e))
                // Don't leave the issuance's keys in Keystore: the holder
                // starts again from the offer.
                closeIssuance()
                resumeDeferred()
            }
        }
        refresh()
    }

    /** Completes, after a relaunch, an issuance whose authorization was in progress when the app was killed. */
    private suspend fun resume(redirect: String) {
        val wallet = wallet ?: return
        if (busy) return
        phase = Phase.Receiving
        try {
            val s = wallet.resumeIssuance(redirect)
            issuance = s
            offer = s.offer
            requestCredentials(s)
        } catch (e: WalletException) {
            if (e.code == WalletException.Code.notFound) {
                phase = Phase.Idle
                notice = "That sign-in has expired or was already used. Open the offer again."
            } else {
                phase = Phase.Failed(describe(e))
                closeIssuance()
            }
        }
        refresh()
    }

    private suspend fun requestCredentials(issuance: Issuance) {
        val result = issuance.requestCredentials()
        var summary = "Received ${result.credentials.size} credential(s)"
        if (result.deferred.isNotEmpty()) summary += ", ${result.deferred.size} deferred"
        if (result.failed.isNotEmpty()) {
            val reasons = result.failed.joinToString("; ") { f ->
                "${f.configurationID}: ${f.code}" + (f.protocolError?.let { " ($it)" } ?: "")
            }
            summary += "; ${result.failed.size} couldn't be issued — $reasons"
        }
        phase = Phase.Done(summary)
        // Deferred credentials are kept in the credential store, with what
        // polling them needs: they outlive the issuance, and the app
        // quitting.
        closeIssuance()
        result.deferred.forEach(::track)
        // Accepted: keep their logos now, so showing them fetches nothing.
        keepLogos(result.credentials)
    }

    /**
     * Fetches and keeps [credentials]' logos (LogoStore): from local
     * addresses too only for a development configuration in a
     * debuggable build, as the wallet's own requests.
     */
    private suspend fun keepLogos(credentials: List<CredentialSummary>) {
        val config = config ?: return
        val app = getApplication<Application>()
        val development = config.wallet.development != null && app.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0
        LogoStore.fetch(app, credentials, DevelopmentTLS.socketFactory(app, config), development)
    }

    // Deferred credentials

    /**
     * A credential the issuer will issue later, polled at the issuer's
     * interval until it's issued or denied. The wallet keeps it in the
     * credential store, so after a relaunch it's resumed.
     */
    data class PendingCredential(val id: String, val configurationID: String, val intervalSeconds: Double, val state: State) {
        sealed interface State {
            data object Waiting : State
            data object Checking : State
            data object Denied : State
            data class Failed(val message: String) : State
        }
    }

    val pending = mutableStateListOf<PendingCredential>()
    private val pollJobs = mutableMapOf<String, Job>()

    /** Picks up the deferred credentials the wallet holds — from before the app last quit — and polls them. */
    private suspend fun resumeDeferred() {
        val held = runCatching { wallet?.deferredCredentials() }.getOrNull() ?: return
        held.forEach(::track)
    }

    private fun track(d: DeferredCredential) {
        if (pending.any { it.id == d.id }) return
        pending += PendingCredential(d.id, d.configurationID, d.intervalSeconds, PendingCredential.State.Waiting)
        schedule(d.id)
    }

    /** Polls [id] once its interval has passed (at least a second). */
    private fun schedule(id: String) {
        val p = pending.firstOrNull { it.id == id } ?: return
        pollJobs[id]?.cancel()
        pollJobs[id] = viewModelScope.launch {
            delay((maxOf(p.intervalSeconds, 1.0) * 1000).toLong())
            poll(id)
        }
    }

    /** Asks the issuer about [id] now. */
    fun checkAgain(id: String) {
        pollJobs[id]?.cancel()
        viewModelScope.launch { poll(id) }
    }

    private suspend fun poll(id: String) {
        val wallet = wallet ?: return
        if (pending.none { it.id == id }) return
        update(id) { it.copy(state = PendingCredential.State.Checking) }
        try {
            when (val status = wallet.pollDeferred(id)) {
                is DeferredStatus.Pending -> {
                    update(id) { it.copy(state = PendingCredential.State.Waiting, intervalSeconds = status.intervalSeconds) }
                    schedule(id)
                }
                is DeferredStatus.Issued -> {
                    // This poll is that job: cancelling it would cancel the
                    // refresh below, and the new credential wouldn't show.
                    forget(id, cancel = false)
                    phase = Phase.Done("Received a deferred credential")
                    keepLogos(listOf(status.credential))
                    refresh()
                }
            }
        } catch (e: WalletException) {
            if (e.code == WalletException.Code.credentialDenied) {
                // The wallet has already forgotten it; the row stays until it's dismissed.
                update(id) { it.copy(state = PendingCredential.State.Denied) }
            } else {
                update(id) { it.copy(state = PendingCredential.State.Failed(describe(e))) }
                // A failure trying again may fix: keep polling, less often.
                if (e.isRetryable) {
                    update(id) { it.copy(intervalSeconds = minOf(maxOf(it.intervalSeconds, 1.0) * 2, 60.0)) }
                    schedule(id)
                }
            }
        }
    }

    /** Removes a denied credential's row. */
    fun dismiss(id: String) = forget(id)

    /** Gives up on a credential that can't be checked — its access token expired, say — deleting it and its keys. */
    fun abandon(id: String) = viewModelScope.launch {
        runCatching { wallet?.abandonDeferred(id) }
        forget(id)
    }

    private fun update(id: String, change: (PendingCredential) -> PendingCredential) {
        val i = pending.indexOfFirst { it.id == id }
        if (i >= 0) pending[i] = change(pending[i])
    }

    private fun forget(id: String, cancel: Boolean = true) {
        val job = pollJobs.remove(id)
        if (cancel) job?.cancel()
        pending.removeAll { it.id == id }
    }

    /** Stops receiving — the request in progress included — and ends the offer. */
    fun cancelOffer() = viewModelScope.launch {
        receiveJob?.cancel()
        receiveJob?.join()
        receiveJob = null
        closeIssuance()
        phase = Phase.Idle
        offerError = null
    }

    suspend fun detail(c: CredentialSummary): CredentialDetail? = runCatching { wallet?.credential(c.id) }.getOrNull()

    fun delete(c: CredentialSummary) = viewModelScope.launch {
        runCatching { wallet?.deleteCredential(c.id) }
        refresh()
    }

    /**
     * Lists the credentials again, as the activity resumes, and refreshes
     * any used up, as after presenting here: [GetCredentialActivity]
     * presents with its own model, using copies, while this one is in
     * the background. Not during an issuance or a presentation of this
     * model's own.
     */
    fun reload() {
        viewModelScope.launch {
            refresh()
            if (crlsDue) refreshCRLs()
            if (issuance == null && presentation == null) refreshUsedUp()
        }
    }

    // Revocation lists

    /**
     * How a refresh of Certificate Revocation Lists ended: what each
     * distribution point did and when to refresh next ([result]), or why
     * it couldn't run ([error]); and when.
     */
    data class CRLRefresh(val result: CRLRefreshResult?, val error: String?, val at: Instant)

    /** The wallet's last refresh of its revocation lists, this launch. */
    var walletCRLs by mutableStateOf<CRLRefresh?>(null)
        private set

    /** The reader's last refresh of its revocation lists, this launch. */
    var readerCRLs by mutableStateOf<CRLRefresh?>(null)
        private set
    var refreshingCRLs by mutableStateOf(false)
        private set

    /** Whether the configuration has the wallet fetch revocation lists. */
    val walletFetchesCRLs: Boolean
        get() = config?.wallet?.revocation?.let { it.distributionPointsFromRoots || it.distributionPoints.isNotEmpty() } ?: false

    /** Whether the configuration has the reader fetch revocation lists. */
    val readerFetchesCRLs: Boolean
        get() = config?.reader?.let { it.crlDistributionPointsFromRoots || !it.crlDistributionPoints.isNullOrEmpty() } ?: false

    /** Whether the reader checks a document signer's chain against its CA's revocation list. */
    val readerChecksIssuerRevocation: Boolean
        get() = config?.reader?.revocation?.contains(ProximityReaderConfiguration.RevocationRole.ISSUER) == true

    /**
     * Whether the lists are due again: a refresh failed, or its
     * nextRefresh has passed. The first, at launch, is the launch's.
     */
    private val crlsDue: Boolean
        get() = listOfNotNull(walletCRLs, readerCRLs).any { last ->
            last.error != null || last.result?.let { !it.nextRefresh.isAfter(Instant.now()) } ?: true
        }

    /**
     * Fetches the wallet's and the reader's Certificate Revocation Lists
     * from the CAs' distribution points and keeps them for the next
     * launch: at launch, on returning to the app once they're due, and
     * from the settings. Nothing refreshes them while the app is closed;
     * an app that must keep them current then schedules `refreshCRLs`
     * with WorkManager at the result's nextRefresh (the library's
     * GoingToProduction guide). Lists past their nextUpdate refuse their
     * CAs' certificates until the next refresh. A wallet list that
     * changed may revoke, or reinstate, a held credential's issuer
     * certificate, so with [recheck] every credential's status is checked
     * again then.
     */
    suspend fun refreshCRLs(recheck: Boolean = true) {
        if (refreshingCRLs) return
        refreshingCRLs = true
        try {
            val w = wallet
            if (walletFetchesCRLs && w != null) {
                walletCRLs = fetchCRLs(walletCRLs, DemoConfiguration.CRLS) { w.refreshCRLs() }
                if (recheck && walletCRLs?.result?.results.orEmpty().any { it.outcome == CRLRefreshResult.Outcome.UPDATED }) checkAllStatuses()
            }
            if (readerFetchesCRLs) {
                readerCRLs = fetchCRLs(readerCRLs, DemoConfiguration.READER_CRLS) {
                    (reader ?: throw IllegalStateException(notice ?: "the reader couldn't be made")).refreshCRLs()
                }
            }
        } finally {
            refreshingCRLs = false
        }
    }

    /** Runs [refresh], keeping the lists it returns under [key]; [last] is the refresh before, whose result stays shown on a failure. */
    private suspend fun fetchCRLs(last: CRLRefresh?, key: String, refresh: suspend () -> CRLRefreshResult): CRLRefresh =
        try {
            val result = refresh()
            prefs.edit().putString(key, result.crls).apply()
            CRLRefresh(result, null, Instant.now())
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            CRLRefresh(last?.result, describe(e), Instant.now())
        }

    suspend fun refresh() {
        val wallet = wallet ?: return
        try {
            credentials = wallet.credentials()
            loadClaims(emptySet())
            // In the background: the list needn't wait for Credential Manager.
            viewModelScope.launch { registerDigitalCredentials(wallet) }
        } catch (e: WalletException) {
            phase = Phase.Failed("Couldn't list credentials: " + describe(e))
        }
    }

    /**
     * Loads the claims of credentials not loaded yet, and of [reload] (a
     * refresh can change them, such as an age claim), dropping those of
     * credentials no longer held.
     */
    private suspend fun loadClaims(reload: Set<String>) {
        val wallet = wallet ?: return
        claims.keys.retainAll { id -> credentials.any { it.id == id } && id !in reload }
        for (c in credentials) {
            if (c.id !in claims) runCatching { wallet.credential(c.id).claims }.getOrNull()?.let { claims[c.id] = it }
        }
    }

    /**
     * The held credentials grouped by whose they are — the holder's name
     * and date of birth from their claims — those of one holder oldest
     * first, and those naming no holder last.
     */
    val credentialsByHolder: List<Pair<Holder?, List<CredentialSummary>>>
        get() {
            val groups = LinkedHashMap<String, Pair<Holder?, MutableList<CredentialSummary>>>()
            for (c in credentials.sortedBy { it.receivedAt }) {
                val holder = Holder.of(claims[c.id])
                val key = holder?.let { "${it.name.orEmpty()}|${it.birthDate.orEmpty()}" }.orEmpty()
                val group = groups.getOrPut(key) { holder to mutableListOf() }
                group.second += c
                if (group.first?.portrait == null && holder?.portrait != null) groups[key] = holder to group.second
            }
            return groups.entries.sortedWith(compareBy<Map.Entry<String, *>>({ it.key.isEmpty() }, { it.key })).map { it.value }
        }

    /** Checks a credential's revocation status in its issuer's status list. Returns why it couldn't, if it couldn't. */
    suspend fun checkStatus(id: String): String? {
        val wallet = wallet ?: return "The wallet isn't configured."
        return try {
            val checked = wallet.checkStatus(id)
            credentials = credentials.map { if (it.id == id) checked else it }
            null
        } catch (e: WalletException) {
            describe(e)
        }
    }

    /** How refreshing a credential's copies ended. */
    sealed interface RefreshOutcome {
        data class Refreshed(val copies: Int) : RefreshOutcome
        data object Deferred : RefreshOutcome
        data object ReissueRequired : RefreshOutcome
        data class Failed(val reason: String) : RefreshOutcome
    }

    /** Replaces a credential's copies with a fresh batch, without the holder, using the refresh token its issuance kept. */
    suspend fun refreshCopies(id: String): RefreshOutcome {
        val wallet = wallet ?: return RefreshOutcome.Failed("The wallet isn't configured.")
        return try {
            val refreshed = wallet.refreshCredential(id)
            credentials = credentials.map { if (it.id == id) refreshed.credential else it }
            loadClaims(setOf(id))
            refreshed.deferred?.let {
                track(it)
                RefreshOutcome.Deferred
            } ?: RefreshOutcome.Refreshed(refreshed.credential.copies)
        } catch (e: WalletException) {
            if (e.code == WalletException.Code.reissueRequired) {
                refresh()
                RefreshOutcome.ReissueRequired
            } else {
                RefreshOutcome.Failed(describe(e))
            }
        }
    }

    /**
     * Refreshes, without the holder, each credential with a refresh token
     * and no unused copy left — after a presentation, and at launch — so
     * the next verifier gets a fresh copy rather than one another has
     * seen. Quietly: one that fails for now is tried again next time.
     */
    private suspend fun refreshUsedUp() {
        val wallet = wallet ?: return
        for (c in credentials.filter { it.refreshable && it.copiesLeft == 0 }) {
            try {
                val refreshed = wallet.refreshCredential(c.id)
                credentials = credentials.map { if (it.id == c.id) refreshed.credential else it }
                refreshed.deferred?.let(::track)
            } catch (e: WalletException) {
                if (e.code == WalletException.Code.reissueRequired) {
                    notice = "Every copy of a credential has been shared, and it can't be refreshed any more: receive it again from the issuer."
                    refresh()
                }
            }
        }
    }

    /**
     * Checks every credential's status, at launch: one status list per
     * issuer covers many credentials, so this tells no issuer which
     * credentials the holder has. Quietly.
     */
    private suspend fun checkAllStatuses() {
        val wallet = wallet ?: return
        for (c in credentials) {
            runCatching { wallet.checkStatus(c.id) }.getOrNull()?.let { checked ->
                credentials = credentials.map { if (it.id == c.id) checked else it }
            }
        }
    }

    private suspend fun closeIssuance() {
        runCatching { issuance?.close() }
        issuance = null
        offer = null
        authorized = false
    }

    // In person (ISO/IEC 18013-5 over BLE)

    /** The in-person presentation in progress, the holder's side. */
    var inPerson by mutableStateOf<InPersonSession?>(null)
        private set
    var inPersonState by mutableStateOf<ProximityPresentation.State?>(null)
        private set
    private var inPersonJob: Job? = null
    private var armingJob: Job? = null
    /** Closing the session closeInPerson ended, until it lets go of the radios. */
    private var closingJob: Job? = null
    /** How presenting in person engages the reader, as chosen in the app's settings: QR by default. */
    var inPersonEngagement by mutableStateOf(
        prefs.getString(ENGAGEMENT, null).let { saved -> InPersonEngagement.entries.firstOrNull { it.name == saved } } ?: InPersonEngagement.QR,
    )
        private set

    /** Chooses how presenting in person engages the reader, from the next session. */
    fun chooseEngagement(choice: InPersonEngagement) {
        closeInPerson()
        inPersonEngagement = choice
        prefs.edit().putString(ENGAGEMENT, choice.name).commit()
    }

    fun refreshNfcForeground() {
        val session = inPerson?.takeIf { it.nfc } ?: return
        // A biometric prompt can resume the activity after sharing has ended.
        // Keep terminal sessions from reacquiring routing preference.
        if (session.state.value.isFinal) {
            releaseNfcForeground()
            return
        }
        activity.get()?.let { host ->
            val preferred = runCatching { session.preferForeground(host) }.getOrDefault(false)
            if (!preferred) notice = "Could not prefer this wallet for NFC. Keep this screen open and choose this wallet if Android asks which app to use."
        }
    }

    fun releaseNfcForeground() {
        activity.get()?.let { host -> runCatching { inPerson?.releaseForeground(host) } }
    }

    /**
     * Starts sharing in person: the QR code to show, and advertising. The
     * Bluetooth permissions are the screen's to have asked for.
     */
    fun shareInPerson() {
        val wallet = wallet ?: return
        if (busy || inPerson != null || armingJob?.isActive == true) return
        notice = null
        armingJob = viewModelScope.launch {
        // The last session may still hold Bluetooth: after a share it
        // waits for the reader to disconnect.
        closingJob?.join()
        try {
            val p = startInPerson(wallet)
            inPerson = p
            refreshNfcForeground()
            inPersonJob = viewModelScope.launch {
                p.state.collect { s ->
                    inPersonState = s
                    if (s.isFinal) { releaseNfcForeground(); refresh() }
                }
            }
        } catch (e: ProximityException) {
            notice = e.description
        } catch (e: WalletException) {
            notice = describe(e)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            notice = describe(e)
        }
        }
    }

    /** Starts the in-person session [inPersonEngagement] asks for. */
    private suspend fun startInPerson(wallet: Wallet): InPersonSession {
        val e = inPersonEngagement
        return when {
            !e.nfc -> InPersonSession.Qr(wallet.startProximityPresentation(getApplication(), modes = bleModes))
            // Both offered: the first reader to engage, by QR or by tap, wins.
            e.qr -> InPersonSession.Combined(wallet.startCombinedPresentation(getApplication(), modes = bleModes,
                nfc = NfcEngagementOptions(negotiated = e.negotiated, nfcData = e.nfcData)))
            else -> InPersonSession.Nfc(wallet.startNfcPresentation(getApplication(), modes = bleModes,
                negotiated = e.negotiated, nfcData = e.nfcData))
        }
    }

    /**
     * Shares [answers] with the reader in one response: each a requested
     * document, the credential answering it, and its chosen elements. The
     * holder confirms once for them all.
     */
    fun respondInPerson(answers: List<MdocPresentation.Answer>) {
        val p = inPerson ?: return
        viewModelScope.launch {
            // A cancelled prompt leaves the request standing.
            val what = if (answers.size > 1) "Share ${answers.size} documents with the reader." else "Share your credential with the reader."
            if (!confirmHolder(what)) return@launch
            try {
                p.respond(answers)
            } catch (e: WalletException) {
                // A cancelled prompt leaves the request standing: try again or decline.
                notice = describe(e)
            } catch (e: ProximityException) {
                notice = e.description
            }
        }
    }

    /**
     * Asks for the holder's fingerprint, face or screen lock before a
     * presentation's holder keys sign: whether they confirmed. Holder keys
     * don't ask themselves (sharedKeys): they also sign each Credential
     * Request's proof, so a key asking for each use would ask whenever the
     * app refreshes copies in the background.
     */
    private suspend fun confirmHolder(reason: String): Boolean {
        val host = activity.get() ?: return false
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) return confirmWithScreenLock(host, reason)
        return suspendCancellableCoroutine { cont ->
            val cancel = CancellationSignal()
            cont.invokeOnCancellation { cancel.cancel() }
            BiometricPrompt.Builder(host)
                .setTitle("Confirm it's you")
                .setSubtitle(reason)
                .setAllowedAuthenticators(Authenticators.BIOMETRIC_STRONG or Authenticators.DEVICE_CREDENTIAL)
                .build()
                .authenticate(cancel, host.mainExecutor, object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                        cont.resume(true)
                    }

                    override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                        cont.resume(false)
                    }
                })
        }
    }

    /**
     * [confirmHolder] before API 30, which can't ask for biometrics or the
     * screen lock in one prompt: the system's screen lock confirmation,
     * which offers the fingerprint too where the device has one.
     */
    private suspend fun confirmWithScreenLock(host: Activity, reason: String): Boolean {
        val registry = (host as? ComponentActivity)?.activityResultRegistry ?: return false
        @Suppress("DEPRECATION") // its replacement, BiometricPrompt's, is API 30's
        val intent = host.getSystemService(KeyguardManager::class.java)
            .createConfirmDeviceCredentialIntent("Confirm it's you", reason) ?: return false
        return suspendCancellableCoroutine { cont ->
            lateinit var launcher: ActivityResultLauncher<Intent>
            launcher = registry.register("confirmHolder", ActivityResultContracts.StartActivityForResult()) { result ->
                launcher.unregister()
                if (cont.isActive) cont.resume(result.resultCode == Activity.RESULT_OK)
            }
            cont.invokeOnCancellation { launcher.unregister() }
            launcher.launch(intent)
        }
    }

    fun declineInPerson() {
        val p = inPerson ?: return
        viewModelScope.launch { p.decline() }
    }

    /** Ends the in-person session now, whatever it was doing: it ends as Cancelled, which the screen shows with Done. */
    fun cancelInPerson() {
        inPerson?.cancel()
    }

    /** Leaves the in-person screen, ending the session if it's still going. */
    fun closeInPerson() {
        armingJob?.cancel()
        releaseNfcForeground()
        val session = inPerson
        session?.cancel()
        if (session != null) closingJob = viewModelScope.launch { session.close() }
        inPersonJob?.cancel()
        inPerson = null
        inPersonState = null
    }

    // Reader mode

    /** Whether the demo reader is configured: the services gave it an identity. */
    val readerAvailable: Boolean get() = config?.reader != null

    /** A holder's engagement another app handed over (an mdoc: link), for reader mode to read. */
    var engagementToRead by mutableStateOf<String?>(null)

    var reading by mutableStateOf<ProximityReaderSession?>(null)
        private set
    var readingState by mutableStateOf<ProximityReaderSession.State?>(null)
        private set
    var readingPreset by mutableStateOf<ReaderPreset?>(null)
        private set
    private var readingJob: Job? = null
    private var nfcReadJob: Job? = null
    var nfcReadPreset by mutableStateOf<ReaderPreset?>(null)
        private set

    fun armNfcReader(preset: ReaderPreset) {
        closeReading()
        notice = null
        nfcReadPreset = preset
        refreshNfcReader()
    }

    fun refreshNfcReader() {
        val host = activity.get() ?: return
        val preset = nfcReadPreset ?: return
        val adapter = android.nfc.NfcAdapter.getDefaultAdapter(host)
        if (adapter?.isEnabled != true) { notice = "Turn on NFC and try again."; return }
        adapter.enableReaderMode(host, { tag ->
            viewModelScope.launch {
                if (nfcReadPreset !== preset || nfcReadJob?.isActive == true || reading != null) return@launch
                nfcReadJob = viewModelScope.launch {
                    try {
                        val session = reader?.startFromNfc(getApplication(), tag, preset.documents) ?: return@launch
                        reading = session
                        readingPreset = preset
                        readingJob = viewModelScope.launch { session.state.collect { readingState = it } }
                    } catch (e: CancellationException) { throw e }
                    catch (e: Exception) { notice = describe(e) }
                }
            }
        }, android.nfc.NfcAdapter.FLAG_READER_NFC_A or android.nfc.NfcAdapter.FLAG_READER_NFC_B or android.nfc.NfcAdapter.FLAG_READER_SKIP_NDEF_CHECK, null)
    }

    fun pauseNfcReader() { activity.get()?.let { android.nfc.NfcAdapter.getDefaultAdapter(it)?.disableReaderMode(it) } }

    private var madeReader: ProximityReader? = null

    /** The demo reader, made on first use from the configuration's `reader`; null without one, or when it can't be made (the notice says why). */
    private val reader: ProximityReader?
        get() = madeReader ?: makeReader()?.also { madeReader = it }

    private fun makeReader(): ProximityReader? {
        val r = config?.reader ?: return null
        val saved = prefs.getString(DemoConfiguration.READER_CRLS, null).orEmpty()
        return runCatching {
            try {
                ProximityReader(readerConfiguration(r, saved), DemoReaderKeys(r))
            } catch (e: WalletException) {
                if (e.code != WalletException.Code.invalidInput || saved.isEmpty()) throw e
                // Saved lists the reader refuses: start without them, and
                // the next refresh fetches them again.
                prefs.edit().remove(DemoConfiguration.READER_CRLS).apply()
                ProximityReader(readerConfiguration(r, ""), DemoReaderKeys(r))
            }
        }.onFailure { notice = describe(it) }.getOrNull()
    }

    /**
     * A production reader's decisions: the demo's one IACA issues every
     * type it reads. The roles the configuration names are checked
     * against the IACA's Certificate Revocation List — the document
     * signer's chain, and a status list signer's — with [crls] the lists
     * last fetched, refreshed by [refreshCRLs]; the others decline it, as
     * for services that publish no CRLs. A shipping reader checks both.
     * A status list signed over a day ago is refused, so one from before
     * a revocation, served again, isn't accepted until its exp: the
     * demo's issuers sign theirs every minute.
     */
    private fun readerConfiguration(r: DemoConfiguration.Reader, crls: String): ProximityReaderConfiguration {
        val checked = r.revocation.orEmpty()
        return ProximityReaderConfiguration(
            issuers = ProximityReaderConfiguration.IssuerTrust(r.issuerRoots, anyIssuerForAnyType = true),
            readerAuthentication = ProximityReaderConfiguration.ReaderAuthentication(DemoReaderKeys.ID, r.readerChain),
            maxClockSkewSeconds = 300,
            revocation = ProximityReaderConfiguration.Revocation(
                roles = checked,
                declined = ProximityReaderConfiguration.RevocationRole.entries.filter { it !in checked },
                crls = crls,
                distributionPoints = r.crlDistributionPoints.orEmpty(),
                distributionPointsFromRoots = r.crlDistributionPointsFromRoots,
                requireHTTPS = r.crlRequireHTTPS,
            ),
            status = StatusLists(maxAgeSeconds = 86_400),
            statusCheck = ProximityReaderConfiguration.StatusCheck.CHECK,
            // With the development CA the wallet trusts (DevelopmentTLS),
            // for refreshCRLs's https fetches.
            development = if (r.development) Development(config?.wallet?.development?.roots.orEmpty()) else null,
        )
    }

    /** Reads the holder's [qrCode], asking for [preset]. */
    fun read(qrCode: String, preset: ReaderPreset) {
        val reader = reader ?: return
        try {
            val session = reader.start(getApplication(), qrCode, preset.documents)
            reading = session
            readingPreset = preset
            readingJob = viewModelScope.launch { session.state.collect { readingState = it } }
        } catch (e: ProximityException) {
            notice = e.description
        } catch (e: WalletException) {
            notice = describe(e)
        }
    }

    fun closeReading() {
        nfcReadPreset = null
        nfcReadJob?.cancel()
        pauseNfcReader()
        engagementToRead = null
        reading?.cancel()
        readingJob?.cancel()
        reading = null
        readingState = null
        readingPreset = null
    }

    companion object {
        /**
         * The process's one Wallet, for the configuration and copy
         * policy it was made with. The app's model and
         * [GetCredentialActivity]'s share it: two over the same store
         * would each serialize only their own work, so a refresh token
         * could be used twice, or a copy's presented mark lost.
         */
        private var shared: Triple<DemoConfiguration, WalletConfiguration.CopyPolicy, Wallet>? = null

        @Synchronized
        private fun sharedWallet(config: DemoConfiguration, policy: WalletConfiguration.CopyPolicy, make: () -> Wallet): Wallet {
            shared?.let { (c, p, w) -> if (c == config && p == policy) return w }
            return make().also { shared = Triple(config, policy, it) }
        }

        /**
         * The shared Wallet's keys. Holder keys need no authentication for
         * each use: the holder confirms each presentation instead
         * (confirmHolder), not each issuance or refresh.
         */
        private val sharedKeys by lazy {
            AndroidKeystoreKeyStore(AndroidKeystoreKeyStore.Options(holderUserAuthentication = false))
        }

        private const val COPY_POLICY = "demo-copy-policy"
        private const val BLE_MODES = "demo-ble-modes"
        private const val ENGAGEMENT = "demo-in-person-engagement"

        /** Credential Offer links' scheme, and presentation requests'. */
        fun isRequest(uri: Uri): Boolean = uri.scheme in setOf("openid4vp", "haip-vp")
        fun isWalletLink(uri: Uri): Boolean =
            isRequest(uri) || uri.scheme in setOf("openid-credential-offer", "haip-vci")

        /** An error as the holder sees it: the wallet's own sentence, and — for the demo — its code. */
        fun describe(e: Throwable): String {
            // An error's message is fit for logs: it never carries claims,
            // a URL's path or query, or a remote party's own text.
            android.util.Log.w("DemoWallet", e.toString())
            return describeOnly(e)
        }

        /**
         * Why a reader refused a document, when its certificate revocation
         * is why ([WalletException.isCertificateRevoked],
         * [WalletException.isNoCurrentCRL]), which the demo spells out.
         */
        fun revocationReason(e: Throwable): String? {
            val w = e as? WalletException ?: return null
            return when {
                w.isCertificateRevoked ->
                    "its issuer's document signer has been revoked (its CA's revocation list names it). Receive the credential again."
                w.isNoCurrentCRL ->
                    "there's no current revocation list for its issuer's CA. Refresh the revocation lists in Settings."
                else -> null
            }
        }

        private fun describeOnly(e: Throwable): String =
            if (e is WalletException) "${e.description} (${e.code}${e.protocolError?.let { ": $it" } ?: ""})" else e.message ?: e.toString()
    }
}
