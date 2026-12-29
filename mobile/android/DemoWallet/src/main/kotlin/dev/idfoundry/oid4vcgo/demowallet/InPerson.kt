package dev.idfoundry.oid4vcgo.demowallet

import android.app.Activity
import android.graphics.Bitmap
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Contactless
import androidx.compose.material.icons.filled.Error
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.google.zxing.BarcodeFormat
import com.google.zxing.EncodeHintType
import com.google.zxing.qrcode.QRCodeWriter
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel
import dev.idfoundry.oid4vcwallet.ProximityBLEMode
import dev.idfoundry.oid4vcwallet.MdocPresentation
import dev.idfoundry.oid4vcwallet.MdocStatus
import dev.idfoundry.oid4vcwallet.ProximityException
import dev.idfoundry.oid4vcwallet.ProximityPermissions
import dev.idfoundry.oid4vcwallet.ProximityPresentation
import dev.idfoundry.oid4vcwallet.ProximityReader
import dev.idfoundry.oid4vcwallet.ProximityReaderIdentity
import dev.idfoundry.oid4vcwallet.ProximityReaderSession
import dev.idfoundry.oid4vcwallet.VerifiedMdoc
import dev.idfoundry.oid4vcwallet.WalletException
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import java.security.cert.X509Certificate
import java.time.ZoneId
import java.time.format.DateTimeFormatter

/** The reader's outcome text, for the UI tests. */
private const val READER_OUTCOME = "reader-outcome"

/** A request reader mode makes: one or more documents, each a type and its elements. */
data class ReaderPreset(val title: String, val documents: List<ProximityReader.DocumentRequest>) {
    /** One document: [docType]'s [elements]. */
    constructor(title: String, docType: String, elements: Map<String, List<String>>) :
        this(title, listOf(ProximityReader.DocumentRequest(docType, elements)))

    /** What this preset asks of documents of [docType], by namespace; empty when it doesn't ask for that type. */
    fun elementsFor(docType: String): Map<String, List<String>> = documents.firstOrNull { it.docType == docType }?.elements.orEmpty()
}

/**
 * Reader mode's requests: the passport-vdc Photo ID, an mDL, and the test
 * services' mdocs. The "another namespace" ones also ask for an AAMVA
 * element the document doesn't have, to see how a holder answers a
 * request it can only partly meet. The "and" ones ask for two documents
 * in one request: the holder shares either or both.
 */
val readerPresets: List<ReaderPreset> = run {
    val photoID = "org.iso.23220.photoid.1" to "org.iso.23220.1"
    val mdl = "org.iso.18013.5.1.mDL" to "org.iso.18013.5.1"
    val test = "org.example.test.1"
    val test2 = "org.example.test.2"
    val aamva = "org.iso.18013.5.1.aamva" to listOf("DHS_compliance")
    val identity = listOf("family_name", "given_name", "portrait", "age_over_18")
    val name = listOf("family_name", "given_name")
    listOf(
        ReaderPreset("Photo ID: over 18?", photoID.first, mapOf(photoID.second to listOf("age_over_18"))),
        ReaderPreset("Photo ID: name, photo and age", photoID.first, mapOf(photoID.second to identity)),
        ReaderPreset("Photo ID: name, and another namespace's element", photoID.first,
            mapOf(photoID.second to name, aamva)),
        ReaderPreset("Driving licence: over 18?", mdl.first, mapOf(mdl.second to listOf("age_over_18"))),
        ReaderPreset("Driving licence: name, photo and age", mdl.first, mapOf(mdl.second to identity)),
        ReaderPreset("Photo ID and driving licence: name", listOf(
            ProximityReader.DocumentRequest(photoID.first, mapOf(photoID.second to name)),
            ProximityReader.DocumentRequest(mdl.first, mapOf(mdl.second to name)),
        )),
        ReaderPreset("Test mdoc: name", test, mapOf(test to name)),
        ReaderPreset("Test mdoc: name, and another namespace's element", test, mapOf(test to name, aamva)),
        ReaderPreset("Test mdocs 1 and 2: name", listOf(
            ProximityReader.DocumentRequest(test, mapOf(test to name)),
            ProximityReader.DocumentRequest(test2, mapOf(test2 to name)),
        )),
    )
}

/** An element identifier as a label: "age_over_18" → "Age over 18". */
fun elementLabel(identifier: String): String = identifier.replace('_', ' ').replaceFirstChar { it.uppercase() }

/** What became of the elements a reader asked a document for in one namespace that weren't shared under their own names. */
data class AskedElements(val ages: List<AgeAnswer>, val notShared: List<String>) {
    /** An age question another age element answered: `age_over_21` answers `age_over_18` when it's true. */
    data class AgeAnswer(val asked: String, val answeredBy: String, val value: Boolean)

    companion object {
        /** [ageAnswers] is [VerifiedMdoc.ageAnswers], about one namespace of [doctype]'s alone. */
        fun of(asked: List<String>, doctype: String, namespace: String, shared: JsonObject, ageAnswers: Map<String, String>): AskedElements {
            val absent = asked.filter { it !in shared }
            val ages = absent.mapNotNull { identifier ->
                val answer = ageAnswers[identifier].takeIf { namespace == MdocPresentation.ageNamespace(doctype) }
                val value = (shared[answer] as? JsonPrimitive)?.booleanOrNull
                if (answer != null && value != null) AgeAnswer(identifier, answer, value) else null
            }
            return AskedElements(ages, absent - ages.map { it.asked }.toSet())
        }
    }
}

/** [text] as a QR code, [size] pixels square, dark on white. */
fun qrBitmap(text: String, size: Int = 768): Bitmap {
    val matrix = QRCodeWriter().encode(
        text, BarcodeFormat.QR_CODE, size, size,
        mapOf(EncodeHintType.ERROR_CORRECTION to ErrorCorrectionLevel.M, EncodeHintType.MARGIN to 2),
    )
    val pixels = IntArray(size * size) { i -> if (matrix[i % size, i / size]) 0xFF000000.toInt() else 0xFFFFFFFF.toInt() }
    return Bitmap.createBitmap(pixels, size, size, Bitmap.Config.ARGB_8888)
}

/** Asks for [permissions], then runs [then]; [denied] if the holder refuses. */
@Composable
fun rememberBluetoothPermissions(permissions: List<String>, then: () -> Unit, denied: () -> Unit): () -> Unit {
    val context = LocalContext.current
    val launcher = rememberLauncherForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { granted ->
        if (granted.values.all { it }) then() else denied()
    }
    return {
        val missing = ProximityPermissions.missing(context, permissions)
        if (missing.isEmpty()) then() else launcher.launch(missing.toTypedArray())
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun InPersonScaffold(
    title: String,
    onBack: (() -> Unit)?,
    bottomBar: @Composable () -> Unit = {},
    actions: @Composable () -> Unit = {},
    content: @Composable () -> Unit,
) {
    onBack?.let { BackHandler(onBack = it) }
    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(title) },
                navigationIcon = {
                    onBack?.let { IconButton(it, Modifier.testTag("in-person-back")) { Icon(Icons.AutoMirrored.Filled.ArrowBack, "Back") } }
                },
                actions = { actions() },
            )
        },
        bottomBar = bottomBar,
    ) { padding -> Column(Modifier.padding(padding).fillMaxSize()) { content() } }
}

/**
 * The holder's side, in the Present tab: the QR code, the reader's
 * request, and the outcome; with no session, why not, and Try again.
 * Cancel, in the top bar while a session is under way, ends it as
 * Cancelled.
 */
@Composable
fun InPersonScreen(model: WalletModel, bottomBar: @Composable () -> Unit, onLeave: () -> Unit, start: () -> Unit) {
    var certificates by remember { mutableStateOf<List<X509Certificate>?>(null) }
    certificates?.let { chain ->
        return ReaderCertificatesScreen(chain, onBack = { certificates = null })
    }
    val state = model.inPersonState
    BackHandler(onBack = onLeave)
    InPersonScaffold(
        "Share in person", onBack = null, bottomBar = bottomBar,
        actions = { if (model.inPerson != null) InPersonCancel(state, onCancel = { model.cancelInPerson() }) },
    ) {
        if (model.inPerson != null) model.notice?.let {
            Text(it, Modifier.padding(16.dp).testTag("in-person-notice"), color = Color(0xFFE65100))
        }
        when {
            model.inPerson == null -> NoSession(model, start)
            model.inPerson is InPersonSession.Nfc && (state == null || state == ProximityPresentation.State.WaitingForReader) ->
                Waiting(if (model.inPersonEngagement.nfcData)
                    "Keep the phones together through consent and sharing by NFC."
                else "Hold the phones together for the NFC tap. Once connected by Bluetooth, you can move them apart.", nfcTap = true)
            state == null || state == ProximityPresentation.State.WaitingForReader || state == ProximityPresentation.State.Connected ->
                QRCodeView(model.inPerson?.qrCode.orEmpty(), connected = state == ProximityPresentation.State.Connected,
                    orTap = model.inPerson is InPersonSession.Combined)
            state is ProximityPresentation.State.RequestReceived -> InPersonConsent(model, state.request, onCertificates = { certificates = it })
            state == ProximityPresentation.State.Responding -> Waiting("Sharing…")
            // Done starts the next session: a new QR code.
            else -> InPersonOutcome(state, onDone = { model.closeInPerson() })
        }
    }
}

/**
 * The holder's Cancel, while a session in [state] isn't over: its QR
 * code or tap offered, a reader connected, its request shown, or the
 * response being sent. Once it is over there's Done instead.
 */
@Composable
internal fun InPersonCancel(state: ProximityPresentation.State?, onCancel: () -> Unit) {
    if (state?.isFinal != true) TextButton(onCancel, Modifier.testTag("in-person-cancel")) { Text("Cancel") }
}

/** No session: Bluetooth off, no permission, or nothing to share. */
@Composable
private fun NoSession(model: WalletModel, start: () -> Unit) {
    Column(Modifier.fillMaxSize().padding(24.dp), horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.Center) {
        Text(
            model.notice ?: if (model.credentials.none { it.format == "mso_mdoc" }) "You hold no mdoc to share in person yet." else "Not sharing.",
            Modifier.testTag("in-person-status"),
        )
        Spacer(Modifier.height(16.dp))
        Button(start, Modifier.testTag("share-in-person"), enabled = model.configured) { Text("Try again") }
    }
}

@Composable
internal fun QRCodeView(qrCode: String, connected: Boolean, orTap: Boolean = false) {
    val bitmap = remember(qrCode) { if (qrCode.isEmpty()) null else qrBitmap(qrCode) }
    Column(Modifier.fillMaxSize().padding(24.dp), horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.Center) {
        if (connected) {
            CircularProgressIndicator()
            Spacer(Modifier.height(16.dp))
            Text("Reader connected: waiting for its request…", Modifier.testTag("in-person-status"))
        } else {
            bitmap?.let {
                // Square, so the white is only the code's own quiet zone.
                Image(
                    it.asImageBitmap(), "QR code for the reader",
                    Modifier.fillMaxWidth().aspectRatio(1f).clip(RoundedCornerShape(8.dp)).background(Color.White).testTag("in-person-qr"),
                )
            }
            // QR and NFC both offered: whichever reader engages first gets the request.
            if (orTap) {
                Spacer(Modifier.height(16.dp))
                NfcTapIndicator(if (bitmap == null) 120.dp else 48.dp)
                Spacer(Modifier.height(8.dp))
                Text(
                    if (bitmap == null) "Hold the phones together for the NFC tap."
                    else "Or hold the phones together for the NFC tap. The first reader to connect gets the request.",
                    Modifier.testTag("in-person-or-tap"),
                )
            }
        }
    }
}

@Composable
private fun Waiting(text: String, nfcTap: Boolean = false) {
    Column(Modifier.fillMaxSize().padding(24.dp), horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.Center) {
        if (nfcTap) NfcTapIndicator() else CircularProgressIndicator()
        Spacer(Modifier.height(16.dp))
        Text(text, textAlign = TextAlign.Center)
    }
}

/** The contactless symbol, pulsing: waiting for the phones to be held together. */
@Composable
internal fun NfcTapIndicator(size: Dp = 120.dp) {
    val pulse by rememberInfiniteTransition(label = "nfc-tap").animateFloat(
        initialValue = 0.85f, targetValue = 1f,
        animationSpec = infiniteRepeatable(tween(900), RepeatMode.Reverse), label = "nfc-tap-scale",
    )
    Icon(
        Icons.Default.Contactless, "NFC tap",
        Modifier.size(size).graphicsLayer { scaleX = pulse; scaleY = pulse; alpha = pulse }.testTag("nfc-tap-indicator"),
        tint = MaterialTheme.colorScheme.primary,
    )
}

/**
 * Who is asking, what for, and the holder's choice: every requested
 * document the wallet holds, each with its elements to tick, shared in
 * one response; the ones it doesn't hold are named.
 */
@Composable
private fun InPersonConsent(model: WalletModel, request: ProximityPresentation.Request, onCertificates: (List<X509Certificate>) -> Unit) {
    // Each document the wallet can answer, by its number in the request, with the held mdoc that answers it.
    val answerable = request.documents.withIndex().mapNotNull { (i, d) -> d.credentials.firstOrNull()?.let { Triple(i, d, it) } }
    val missing = request.documents.filter { it.credentials.isEmpty() }
    // Every element ticked to begin with, keyed by document number and element.
    val chosen = remember(request) {
        mutableStateMapOf<String, Boolean>().apply {
            answerable.forEach { (i, d, _) -> d.elements.forEach { put(choiceKey(i, it), true) } }
        }
    }
    LazyColumn(Modifier.fillMaxSize().padding(horizontal = 16.dp)) {
        item { ReaderCard(request.reader, onCertificates) }
        request.requestInfo?.let { info ->
            item { ReaderSignatureLabel(info.signedByTrustedReader) }
        }
        model.notice?.let { item { Text(it, Modifier.padding(vertical = 8.dp), color = Color(0xFFE65100)) } }
        if (answerable.isEmpty()) {
            item {
                Text(
                    "You have nothing this reader asks for (${request.documents.joinToString { it.doctype }}).",
                    Modifier.padding(vertical = 16.dp).testTag("in-person-nothing"),
                )
            }
        }
        for ((i, document, credential) in answerable) {
            item(key = "document-$i") {
                Text(
                    "It asks for, from ${credential.display?.name ?: document.doctype}:",
                    Modifier.padding(top = 16.dp, bottom = 8.dp).testTag("in-person-document"), fontWeight = FontWeight.SemiBold,
                )
            }
            items(document.elements, key = { choiceKey(i, it) }) { e ->
                val key = choiceKey(i, e)
                val available = document.disclosure(e, credential.id) != null
                val age = if (e.namespace == MdocPresentation.ageNamespace(document.doctype)) document.ageAttestations[credential.id]?.get(e.identifier) else null
                Row(Modifier.fillMaxWidth().clickable(enabled = available) { chosen[key] = !(chosen[key] ?: false) }.testTag("in-person-element"), verticalAlignment = Alignment.CenterVertically) {
                    Checkbox(available && chosen[key] == true, { chosen[key] = it }, enabled = available)
                    Column(Modifier.weight(1f)) {
                        ConsentFieldLabel(e.namespace, e.identifier)
                        if (age != null) {
                            val actual = age.identifier
                            val text = if (actual != null) "Shares " + elementLabel(actual) + ": " + (if (age.value == true) "yes" else "no")
                                else "No signed age answers this question"
                            Text(text, style = MaterialTheme.typography.bodySmall)
                        }
                        if (e.retain) Text("The reader says it will keep this", style = MaterialTheme.typography.bodySmall, color = Color(0xFFE65100))
                    }
                }
            }
        }
        if (answerable.isNotEmpty() && missing.isNotEmpty()) {
            item {
                Text(
                    "It also asks for what you don't have: ${missing.joinToString { it.doctype }}.",
                    Modifier.padding(top = 16.dp).testTag("in-person-missing"), style = MaterialTheme.typography.bodySmall,
                )
            }
        }
        item {
            // A document goes in the response when any of its elements is ticked.
            val answers = answerable.mapNotNull { (i, d, c) ->
                selectedConsentFields(i, d.elements, chosen).mapNotNull { d.disclosure(it, c.id) }
                    .distinct().takeIf { it.isNotEmpty() }?.let { MdocPresentation.Answer(i, c.id, it) }
            }
            Row(Modifier.fillMaxWidth().padding(vertical = 16.dp), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                OutlinedButton({ model.declineInPerson() }, Modifier.weight(1f).testTag("in-person-decline")) { Text("Decline") }
                Button(
                    { model.respondInPerson(answers) },
                    Modifier.weight(1f).testTag("in-person-share"),
                    enabled = answers.isNotEmpty(),
                ) { Text(if (answers.size > 1) "Share ${answers.size} documents" else "Share") }
            }
        }
    }
}

@Composable
internal fun ReaderSignatureLabel(signedByTrustedReader: Boolean) {
    Text(if (signedByTrustedReader) "A trusted reader signed the request details." else "The request details have no trusted reader signature.")
}

internal fun selectedConsentFields(document: Int, elements: List<MdocPresentation.Element>, chosen: Map<String, Boolean>): List<MdocPresentation.Element> =
    elements.filter { chosen[choiceKey(document, it)] == true }

/** A stable Compose item key for arbitrary namespace and identifier strings. */
internal fun choiceKey(document: Int, e: MdocPresentation.Element): String = "$document/${e.namespace.length}/${e.namespace}${e.identifier}"

/** The reader as the wallet knows it: its name and how far it's verified. */
@Composable
private fun ReaderCard(reader: ProximityReaderIdentity, onCertificates: (List<X509Certificate>) -> Unit) {
    val (badge, color) = when (reader.status) {
        ProximityReaderIdentity.Status.Trusted -> "Verified reader" to Color(0xFF2E7D32)
        ProximityReaderIdentity.Status.Untrusted -> "Unverified: its certificate isn't from a reader authority you trust" to Color(0xFFE65100)
        ProximityReaderIdentity.Status.Unauthenticated -> "Unknown reader: it didn't identify itself" to Color(0xFFE65100)
        ProximityReaderIdentity.Status.Invalid -> "Its identity doesn't check out" to Color(0xFFC62828)
    }
    Card(Modifier.fillMaxWidth().padding(top = 16.dp)) {
        Column(Modifier.padding(16.dp)) {
            val name = reader.name.ifEmpty { "A nearby reader" }
            Text(if (reader.status == ProximityReaderIdentity.Status.Trusted) name else "“$name”", style = MaterialTheme.typography.titleLarge, modifier = Modifier.testTag("in-person-reader"))
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(if (reader.status == ProximityReaderIdentity.Status.Trusted) Icons.Default.CheckCircle else Icons.Default.Warning, null, tint = color, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(6.dp))
                Text(badge, color = color, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.testTag("in-person-trust"))
            }
            if (reader.chain.isNotEmpty()) {
                TextButton({ onCertificates(reader.chain) }, Modifier.testTag("in-person-certificates")) { Text("Reader certificate") }
            }
        }
    }
}

@Composable
internal fun InPersonOutcome(state: ProximityPresentation.State, onDone: () -> Unit) {
    val text = when (state) {
        is ProximityPresentation.State.Presented -> "Shared with the reader." + if (state.linkable) " This reader may be able to link this presentation to one you shared elsewhere." else ""
        ProximityPresentation.State.Declined -> "Declined: nothing was shared."
        ProximityPresentation.State.ReaderEnded -> "The reader ended the session."
        ProximityPresentation.State.Cancelled -> "Cancelled."
        is ProximityPresentation.State.Failed -> when (val e = state.error) {
            is ProximityException -> e.description
            is WalletException -> WalletModel.describe(e)
            else -> e.toString()
        }
        else -> ""
    }
    // Shared: a green tick; failed: red; declined, cancelled or ended: neutral.
    val (icon, tint, tag) = when (state) {
        is ProximityPresentation.State.Presented -> Triple(Icons.Default.CheckCircle, Color(0xFF2E7D32), "in-person-shared")
        is ProximityPresentation.State.Failed -> Triple(Icons.Default.Error, Color(0xFFC62828), "in-person-failed")
        else -> Triple(Icons.Default.Info, MaterialTheme.colorScheme.onSurfaceVariant, "in-person-ended")
    }
    Column(Modifier.fillMaxSize().padding(24.dp), horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.Center) {
        Icon(icon, null, Modifier.size(96.dp).testTag(tag), tint = tint)
        Spacer(Modifier.height(16.dp))
        Text(text, Modifier.testTag("in-person-outcome"), textAlign = TextAlign.Center)
        Spacer(Modifier.height(24.dp))
        Button(onDone, Modifier.testTag("in-person-done")) { Text("Done") }
    }
}

/** A reader's certificate chain, leaf first, each certificate in full. */
@Composable
fun ReaderCertificatesScreen(chain: List<X509Certificate>, onBack: () -> Unit) {
    InPersonScaffold("Reader certificate", onBack) {
        LazyColumn(Modifier.fillMaxSize().padding(horizontal = 16.dp)) {
            items(chain.withIndex().toList()) { (i, c) ->
                Text(if (i == 0) "Reader" else if (i == chain.lastIndex) "Root" else "Intermediate", Modifier.padding(top = 16.dp), fontWeight = FontWeight.SemiBold)
                CertificateDetails(c)
                HorizontalDivider(Modifier.padding(top = 12.dp))
            }
        }
    }
}

private val dateFormat: DateTimeFormatter = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm").withZone(ZoneId.systemDefault())

@Composable
private fun CertificateDetails(c: X509Certificate) {
    @Composable
    fun row(label: String, value: String) = Labeled(label, value, Modifier.padding(vertical = 2.dp))
    row("Subject", c.subjectX500Principal.name)
    row("Issuer", c.issuerX500Principal.name)
    row("Valid", "${dateFormat.format(c.notBefore.toInstant())} to ${dateFormat.format(c.notAfter.toInstant())}")
    row("Serial number", c.serialNumber.toString(16))
    c.subjectAlternativeNames?.takeIf { it.isNotEmpty() }?.let { names -> row("Alternative names", names.joinToString { it[1].toString() }) }
    c.extendedKeyUsage?.takeIf { it.isNotEmpty() }?.let { ekus ->
        row("Extended key usage", ekus.joinToString { if (it == "1.0.18013.5.1.6") "mdoc reader authentication ($it)" else it })
    }
    c.keyUsage?.let { bits ->
        val names = listOf("digitalSignature", "nonRepudiation", "keyEncipherment", "dataEncipherment", "keyAgreement", "keyCertSign", "cRLSign", "encipherOnly", "decipherOnly")
        row("Key usage", names.filterIndexed { i, _ -> bits.getOrElse(i) { false } }.joinToString())
    }
    if (c.basicConstraints >= 0) row("Certificate authority", "yes")
    row("Signature algorithm", c.sigAlgName)
    val oids = (c.criticalExtensionOIDs.orEmpty().map { "$it (critical)" } + c.nonCriticalExtensionOIDs.orEmpty()).sorted()
    if (oids.isNotEmpty()) row("Extensions", oids.joinToString("\n"))
    Text(
        "SHA-256 ${java.security.MessageDigest.getInstance("SHA-256").digest(c.encoded).joinToString(":") { "%02X".format(it) }}",
        style = MaterialTheme.typography.bodySmall, fontFamily = FontFamily.Monospace, modifier = Modifier.padding(top = 4.dp),
    )
}

/**
 * The Verify tab, reader mode: choose what to ask for, scan the holder's
 * QR code, see what it verified. Back leaves a reading for the choice,
 * and the choice for the wallet.
 */
@Composable
fun ReaderScreen(model: WalletModel, bottomBar: @Composable () -> Unit, onLeave: () -> Unit) {
    var preset by remember { mutableStateOf<ReaderPreset?>(null) }
    var scanning by remember { mutableStateOf(false) }
    var denied by remember { mutableStateOf(false) }
    val activity = LocalContext.current as? Activity
    DisposableEffect(model, activity) {
        onDispose {
            if (activity?.isChangingConfigurations != true && model.nfcReadPreset != null) model.closeReading()
        }
    }
    val startScan = rememberBluetoothPermissions(ProximityPermissions.reader, then = {
        // An engagement handed over by link needs no scan.
        val given = model.engagementToRead
        if (given != null) preset?.let { model.read(given, it) } else scanning = true
    }, denied = { denied = true })
    if (scanning && preset != null) {
        return ScanScreen(
            onLink = { uri -> scanning = false; model.read(uri.toString(), preset!!) },
            onClose = { scanning = false }, accept = ::mdocEngagement, what = "mdoc",
        )
    }
    val state = model.readingState
    val hasSession = model.reading != null || model.nfcReadPreset != null
    if (!hasSession) BackHandler(onBack = onLeave)
    val back = if (hasSession) ({ model.closeReading(); preset = null }) else null
    InPersonScaffold("Verify in person", onBack = back, bottomBar = bottomBar) {
        when {
            !model.readerAvailable -> Text(
                "Verifying needs a reader in the configuration: see mobile/android/DemoWallet/README.md.",
                Modifier.padding(16.dp).testTag("reader-unavailable"),
            )
            model.reading == null && model.nfcReadPreset != null -> NfcReaderWaiting(
                model.nfcReadPreset!!, model.notice,
                onCancel = { model.closeReading(); preset = null },
                onRetry = { model.nfcReadPreset?.let(model::armNfcReader) },
            )
            model.reading == null -> LazyColumn(Modifier.fillMaxSize().padding(horizontal = 16.dp)) {
                item {
                    Text(
                        if (model.engagementToRead != null) "Read the holder's phone: what to ask for" else "What to ask for",
                        Modifier.padding(vertical = 16.dp), fontWeight = FontWeight.SemiBold,
                    )
                }
                if (denied) item { Text("Allow nearby devices to verify in person.", color = Color(0xFFC62828)) }
                model.notice?.let { item { Text(it, color = Color(0xFFE65100)) } }
                items(readerPresets) { p ->
                    Card(Modifier.fillMaxWidth().padding(vertical = 4.dp).clickable { preset = p; startScan() }.testTag("reader-preset")) {
                        Column(Modifier.padding(16.dp)) {
                            Text(p.title)
                            Text(p.documents.flatMap { it.elements.values.flatten() }.distinct().joinToString { elementLabel(it) }, style = MaterialTheme.typography.bodySmall)
                            // The card scans too; the button says so.
                            Button({ preset = p; startScan() }, Modifier.padding(top = 8.dp).testTag("reader-qr")) {
                                Text(if (model.engagementToRead != null) "Read the holder's phone" else "Scan QR code")
                            }
                            Text("Or tap the holder's phone by NFC:", Modifier.padding(top = 8.dp), style = MaterialTheme.typography.bodySmall)
                            val startNfc = rememberBluetoothPermissions(ProximityPermissions.reader,
                                then = { preset = p; model.armNfcReader(p) }, denied = { denied = true })
                            OutlinedButton(startNfc, Modifier.testTag("reader-nfc")) { Text("Tap with Bluetooth allowed") }
                            TextButton({ preset = p; model.armNfcReader(p) }, Modifier.testTag("reader-nfc-only")) { Text("Tap without asking for Bluetooth") }
                            Text("The holder chooses NFC or Bluetooth transfer. The second option skips asking for Bluetooth permissions.", style = MaterialTheme.typography.bodySmall)
                        }
                    }
                }
            }
            state == null || state == ProximityReaderSession.State.Connecting -> Waiting("Connecting to the holder's phone…")
            state == ProximityReaderSession.State.WaitingForResponse -> Waiting(if (model.reading?.usesNfcData == true)
                "Keep the phones together while the holder agrees and shares by NFC…"
            else "Waiting for the holder to agree…")
            else -> ReaderOutcome(state, model.readingPreset, model.reading?.usesNfcData == true,
                model.reading?.takeUnless { it.usesNfcData }?.mode, model.readerChecksIssuerRevocation,
                onDone = { model.closeReading(); preset = null })
        }
    }
}

/** An armed NFC reader gets a dedicated screen, like the QR scanner does. */
@Composable
internal fun NfcReaderWaiting(preset: ReaderPreset, notice: String?, onCancel: () -> Unit, onRetry: () -> Unit) {
    Column(
        Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(24.dp).testTag("reader-nfc-waiting"),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center,
    ) {
        Text("NFC verification", style = MaterialTheme.typography.headlineSmall)
        Spacer(Modifier.height(16.dp))
        if (notice == null) {
            NfcTapIndicator()
            Spacer(Modifier.height(16.dp))
            Text("Waiting for an NFC tap", Modifier.testTag("reader-nfc-ready"))
        }
        Text(preset.title, Modifier.padding(vertical = 12.dp), fontWeight = FontWeight.SemiBold)
        Text("Hold the holder's phone near this phone's NFC antenna. Keep both phones unlocked and the holder's presentation screen open.")
        Text("The holder selects NFC or Bluetooth transfer. For NFC transfer, keep the phones together through consent and sharing.", Modifier.padding(vertical = 12.dp))
        notice?.let {
            Text(it, Modifier.testTag("reader-nfc-notice"), color = Color(0xFFC62828))
            OutlinedButton(onRetry, Modifier.testTag("reader-nfc-retry")) { Text("Try again") }
        }
        OutlinedButton(onCancel, Modifier.padding(top = 16.dp).testTag("reader-nfc-cancel")) { Text("Cancel NFC") }
    }
}

/**
 * What a reading established: the elements, and how far the document
 * was checked — its status list, and, when [checksIssuerRevocation], its
 * document signer's certificate against its CA's revocation list — or
 * why it wasn't verified.
 */
@Composable
private fun ReaderOutcome(
    state: ProximityReaderSession.State,
    preset: ReaderPreset?,
    usesNfcData: Boolean,
    mode: ProximityBLEMode?,
    checksIssuerRevocation: Boolean,
    onDone: () -> Unit,
) {
    LazyColumn(Modifier.fillMaxSize().padding(horizontal = 16.dp)) {
        when (state) {
            is ProximityReaderSession.State.Verified -> verifiedItems(state.documents, preset, usesNfcData, mode, checksIssuerRevocation)
            ProximityReaderSession.State.Declined -> item { Text("The holder declined.", Modifier.padding(vertical = 24.dp).testTag(READER_OUTCOME)) }
            ProximityReaderSession.State.Cancelled -> item { Text("Cancelled.", Modifier.padding(vertical = 24.dp).testTag(READER_OUTCOME)) }
            is ProximityReaderSession.State.Failed -> item {
                Text(failureText(state.error), Modifier.padding(vertical = 24.dp).testTag(READER_OUTCOME), color = Color(0xFFC62828))
            }
            else -> {}
        }
        item { Button(onDone, Modifier.padding(vertical = 16.dp).testTag("reader-done")) { Text("Done") } }
    }
}

/** [ReaderOutcome]'s items for verified [documents]: a heading, each document, and what wasn't shared at all. */
private fun LazyListScope.verifiedItems(
    documents: List<VerifiedMdoc>,
    preset: ReaderPreset?,
    usesNfcData: Boolean,
    mode: ProximityBLEMode?,
    checksIssuerRevocation: Boolean,
) {
    item {
        Row(Modifier.padding(vertical = 16.dp), verticalAlignment = Alignment.CenterVertically) {
            Icon(Icons.Default.CheckCircle, null, tint = Color(0xFF2E7D32))
            Spacer(Modifier.width(8.dp))
            Text(
                if (documents.size > 1) "Verified ${documents.size} documents" else "Verified",
                style = MaterialTheme.typography.titleLarge, modifier = Modifier.testTag(READER_OUTCOME),
            )
        }
    }
    for ((n, v) in documents.withIndex()) {
        if (documents.size > 1) item { Text(v.doctype, Modifier.padding(top = 8.dp).testTag("reader-document"), fontWeight = FontWeight.SemiBold) }
        claimItems(v, preset?.elementsFor(v.doctype).orEmpty())
        documentItems(v, n == 0, usesNfcData, mode, checksIssuerRevocation)
    }
    // Asked for and not shared at all: the holder may share some documents and not others.
    val absent = preset?.documents.orEmpty().map { it.docType }.filter { dt -> documents.none { it.doctype == dt } }
    if (absent.isNotEmpty()) item { Labeled("Not shared", absent.joinToString(), Modifier.testTag("reader-absent")) }
}

/** Verified document [v]'s elements, by namespace, each followed by what was [asked] for and withheld. */
private fun LazyListScope.claimItems(v: VerifiedMdoc, asked: Map<String, List<String>>) {
    for ((namespace, elements) in v.claims) {
        val o = elements as? JsonObject ?: continue
        for ((identifier, value) in o) item { ReaderClaim(identifier, value) }
        // What was asked for and answered by another age element, or withheld.
        val rest = AskedElements.of(asked[namespace].orEmpty(), v.doctype, namespace, o, v.ageAnswers)
        for (age in rest.ages) item {
            Labeled(elementLabel(age.asked), "${if (age.value) "Yes" else "No"}, from “${elementLabel(age.answeredBy)}”", Modifier.testTag("reader-age-answer"))
        }
        if (rest.notShared.isNotEmpty()) item { Labeled("Not shared", rest.notShared.joinToString { elementLabel(it) }) }
    }
}

/** How far verified document [v] was checked; the [first] shows the session's data transport too. */
private fun LazyListScope.documentItems(
    v: VerifiedMdoc,
    first: Boolean,
    usesNfcData: Boolean,
    mode: ProximityBLEMode?,
    checksIssuerRevocation: Boolean,
) {
    item { HorizontalDivider(Modifier.padding(vertical = 8.dp)) }
    item { Labeled("Document", v.doctype) }
    if (first) item { ReaderDataTransport(usesNfcData, mode) }
    item { Labeled("Issued by", "${v.issuer} (trusted via ${v.trustAnchor})") }
    item { Labeled("Valid", "${dateFormat.format(v.validFrom)} to ${dateFormat.format(v.validUntil)}") }
    item { Labeled("Holder's device", if (v.deviceAuth == "mac") "authenticated (MAC)" else "authenticated (signature)") }
    v.statusList?.let { s ->
        item { Labeled("Status list", "${v.status?.let(::statusWord) ?: "not checked"}: ${s.uri} #${s.index}") }
    }
    item {
        Labeled(
            "Issuer certificate",
            if (checksIssuerRevocation) "not revoked (checked against its CA's revocation list)" else "revocation not checked",
            Modifier.testTag("reader-issuer-revocation"),
        )
    }
}

/** Why a reading failed, as [ReaderOutcome] shows it. */
private fun failureText(e: Throwable): String = when (e) {
    is ProximityException -> e.description
    // A revoked document signer, or no current list to
    // tell, says so; anything else, the error.
    is WalletException -> "Not verified: ${WalletModel.revocationReason(e) ?: WalletModel.describe(e)}"
    else -> e.toString()
}

/** A verified document's status, as the session checked it. */
private fun statusWord(status: MdocStatus): String = when (status) {
    MdocStatus.Valid -> "valid"
    MdocStatus.NoStatus -> "none"
    MdocStatus.Revoked -> "revoked"
    MdocStatus.Suspended -> "suspended"
    is MdocStatus.Other -> "status ${status.value}"
    MdocStatus.Unknown -> "unknown"
}

/** Actual session carrier; an NFC tap alone does not identify the data transport. */
@Composable
internal fun ReaderDataTransport(usesNfcData: Boolean, mode: ProximityBLEMode?) {
    if (usesNfcData) {
        Labeled("Data transfer", "NFC only", Modifier.testTag("reader-data-transport"))
    } else if (mode != null) {
        Column {
            Labeled("Data transfer", "Bluetooth", Modifier.testTag("reader-data-transport"))
            Labeled("Bluetooth", when (mode) {
                ProximityBLEMode.CENTRAL_CLIENT -> "Central client mode: the holder connected to this reader"
                ProximityBLEMode.PERIPHERAL_SERVER -> "Peripheral server mode: this reader connected to the holder"
            }, Modifier.testTag("reader-ble-mode"))
        }
    }
}

@Composable
private fun ReaderClaim(identifier: String, value: JsonElement) {
    val image = remember(value) { Claims.image(value, identifier) }
    if (image != null) {
        Column(Modifier.padding(vertical = 4.dp)) {
            Text(elementLabel(identifier), style = MaterialTheme.typography.labelMedium)
            ClaimImage(image, 120.dp, 120.dp, Modifier.clip(RoundedCornerShape(8.dp)), contentDescription = elementLabel(identifier))
        }
    } else {
        Labeled(elementLabel(identifier), Claims.text(value), Modifier.testTag("reader-claim"))
    }
}

/**
 * The Present tab: it shows its QR code at once, and a new one after each
 * session ends. Leaving the tab ends the session.
 */
@Composable
fun PresentScreen(model: WalletModel, bottomBar: @Composable () -> Unit, onLeave: () -> Unit) {
    val share = rememberShareInPerson(model)
    LaunchedEffect(model.inPerson == null) { if (model.inPerson == null && model.configured) share() }
    DisposableEffect(Unit) { onDispose { model.closeInPerson() } }
    KeepScreenOn()
    InPersonScreen(model, bottomBar, onLeave, start = share)
}

/** Starts sharing in person once the Bluetooth permissions are granted. */
@Composable
fun rememberShareInPerson(model: WalletModel): () -> Unit =
    rememberBluetoothPermissions(
        if (model.inPersonEngagement.usesBluetooth) ProximityPermissions.holder(model.bleModes) else emptyList(),
        then = { model.shareInPerson() },
        denied = { model.notice = "Allow nearby devices to share in person." },
    )

/** Keeps the screen awake while it shows a QR code. */
@Composable
fun KeepScreenOn() {
    val view = androidx.compose.ui.platform.LocalView.current
    LaunchedEffect(Unit) { view.keepScreenOn = true }
    androidx.compose.runtime.DisposableEffect(Unit) { onDispose { view.keepScreenOn = false } }
}
