package oid4vcgo.interop.multipaz

import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import org.multipaz.cbor.Cbor
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.presentment.digitalCredentialsPresentment
import org.multipaz.util.toBase64Url
import org.multipaz.verification.MdocApiDcResponse
import org.multipaz.verification.VerificationUtil
import java.io.File
import kotlin.time.Clock
import kotlin.time.Duration.Companion.days

/** Both ends of this recorded exchange run Multipaz with freshly generated test keys. */
internal suspend fun writeAnnexCFixture(file: File) {
    val pki = Pki.create(validFor = 2.days)
    val holder = Holder.create(pki, pki.readerRoot)
    val recipient = Crypto.createEcPrivateKey(EcCurve.P256)
    val nonce = ByteString(Crypto.secureRandom.nextBytes(16))
    val request = annexCRequest(pki.reader, nonce, recipient.publicKey)
    val response = digitalCredentialsPresentment(
        protocol = ANNEX_C,
        data = request,
        appId = null,
        origin = ORIGIN,
        preselectedDocuments = emptyList(),
        source = holder.source(mac = false),
    )
    val opened = VerificationUtil.decryptDcResponse(
        response = response,
        nonce = nonce,
        origin = ORIGIN,
        responseEncryptionKey = AsymmetricKey.anonymous(recipient),
    ) as MdocApiDcResponse
    val fixture = buildJsonObject {
        put("generator", "Multipaz " + multipazVersion())
        put("verification_time", Clock.System.now().toString())
        put("origin", ORIGIN)
        put("encryption_info", request.getValue("encryptionInfo").jsonPrimitive.content)
        put("recipient_private_key", recipient.d.toBase64Url())
        put("issuer_root", pki.iaca.encoded.toByteArray().toBase64Url())
        put("encrypted_response", response.getValue("data").jsonObject.getValue("response").jsonPrimitive.content)
        put("session_transcript", Cbor.encode(opened.sessionTranscript).toBase64Url())
        put("device_response", Cbor.encode(opened.deviceResponse).toBase64Url())
    }
    file.writeText(Json { prettyPrint = true }.encodeToString(fixture) + "\n")
}
