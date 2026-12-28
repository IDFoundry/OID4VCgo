# Handling errors

Tell the holder what went wrong, retry what may succeed, and log what
helps without personal data.

Every failure from the wallet is a `WalletException`:

- `code`: what kind of failure, stable across releases;
- `protocolError`: the issuer's, Authorization Server's or Verifier's
  own OAuth error code, when it gave one, such as `invalid_grant` for a
  wrong PIN;
- `isRetryable`: whether trying the same step again may succeed. Not
  with input the step used up: a redirect given to
  `completeAuthorization` is spent whatever happened, so begin the
  authorization again;
- `description`: a sentence fit to show the holder;
- `message`: detail for logs. It never carries personal data, a remote
  party's own description, a URL's path or query, or what follows the
  scheme of a URI without `//` (an app's redirect with its `code`, a
  `mailto:` or `urn:` URI), so it's safe to log;
- `refusalRedirect`: for `requestRefused`, where the Verifier asked to
  take the holder. It's a URL, so it isn't in `message`.

In-person sessions add `ProximityException` for Bluetooth failures:
Bluetooth off or unavailable, a missing permission, a timeout, or a
lost connection.

NFC adds three more:

- Starting an NFC or combined presentation with NFC off or missing
  throws `IllegalArgumentException`. Check
  `NfcAdapter.getDefaultAdapter(context)?.isEnabled` first, and offer the
  QR code or NFC settings.
- `ProximityReader.startFromNfc` throws an `IOException` (Android's
  `TagLostException` among them) when the phones part during the tap or
  the tag isn't a holder, and `ProximityException` `TimedOut` when the
  handover takes too long. Ask for another tap.
- With NFC-only transfer, parting the phones before the response is read
  ends the session as `Failed`. Start a new session, and keep the phones
  together through consent.

```kotlin
import dev.idfoundry.oid4vcwallet.ProximityException
import dev.idfoundry.oid4vcwallet.WalletException

/** What to show the holder for an error, and whether to offer to try again. */
fun describe(error: Throwable): Pair<String, Boolean> = when (error) {
    is WalletException -> error.description to error.isRetryable
    is ProximityException -> error.description to (error.reason == ProximityException.Reason.TimedOut ||
        error.reason == ProximityException.Reason.ConnectionLost)
    else -> "Something went wrong." to false
}
```

## The codes

| Code | Meaning | What to do |
|---|---|---|
| `network`, `unavailable` | A service couldn't be reached, or was unavailable | Offer to try again |
| `protocol` | A service refused the request; `protocolError` says why | Retry when `isRetryable` (a wrong PIN, a stale nonce) |
| `authorizationDenied` | The Authorization Server refused the authorization: the holder declined, say | Start again from the offer |
| `credentialDenied` | The issuer refused a deferred credential | Tell the holder |
| `untrustedVerifier` | The Verifier or reader isn't one the wallet trusts, or an in-person request carries a reader signature that doesn't verify: nothing was shown | Tell the holder |
| `untrustedIssuer` | The offer names an issuer outside `issuers.credentialIssuers`: its metadata wasn't fetched, and no PIN asked for. Also an issuer whose metadata isn't signed, or is signed naming another issuer, under `issuerMetadata`'s `requireSigned` and `requireName`; and resuming, refreshing or polling a deferred credential from an issuer the list no longer names: nothing was sent to it, and what the wallet holds from it is kept | Tell the holder |
| `tlsPin` | A pinned host's certificate matched none of its `tlsPins`: an interception, or keys changed beyond the pins. Nothing was sent | Don't retry; tell the holder to try another network, or ship new pins |
| `requestRefused` | The wallet refused a Verifier's request it must not answer (`transaction_data` it doesn't support, say) and told the Verifier; `protocolError` is the code it sent. Nothing was shown | From a link, open the exception's `refusalRedirect` if it has one, asking the holder first when it isn't `https`; over the DC API, return a failure to the page. Tell the holder the request wasn't answered |
| `documentNotValid` | A `ProximityReader` checking status (`StatusCheck.CHECK`) verified a document whose revocation status isn't valid; `protocolError` is the status (`invalid`, `suspended`, `unknown`, or `0x` and a value) | Don't accept the document, and show its `description` |
| `noMatchingCredential` | No held credential answers the request | Decline |
| `invalidSelection` | The selection doesn't answer the request | Choose again |
| `deliveryUnknown` | A response may or may not have reached the Verifier: it isn't sent again | Ask the holder to check with the Verifier |
| `reissueRequired` | A credential can't be refreshed | Receive it again from the issuer |
| `profileViolation` | Under the `HAIP` issuance profile, the issuer doesn't follow HAIP 1.0 | Tell the holder: the wallet doesn't receive from this issuer |
| `bearerAccessToken` | The issuer's Authorization Server issued a Bearer access token, which the wallet takes only with `issuance.allowBearerAccessTokens`, or a refresh grant or deferred credential was kept with one | Tell the holder: the wallet doesn't receive from this issuer |
| `clientAuthUnsupported` | The issuer needs a Wallet Attestation the wallet can't give: no `WalletProvider` or `clientID` | Tell the holder, or configure a provider |
| `proofUnsupported` | The wallet can't hold the credential, or the issuer needs a proof it can't give (a key attestation needs a `WalletProvider`, and a `clientID` for an issuance that redeems a pre-authorized code without client authentication) | Tell the holder |
| `notFound` | No such credential, deferred credential or authorization | Refresh the list |
| `wrongStep` | The session isn't at that step | A bug in the app's flow |
| `cancelled` | The call was cancelled (a cancelled coroutine ends with its own `CancellationException` instead), or the holder dismissed a holder key's prompt (`HolderCancelledException`) | Nothing |
| `invalidInput` | A link, PIN or configuration isn't valid | Tell the holder, or fix the configuration |
| `platform` | The key store, credential store or Wallet Provider failed. When the provider refused (`WalletProviderRefusedException`), `protocolError` is its error code: `instance_not_active` (suspended), `instance_revoked`, `invalid_signed_request`, … | Show its `description`; without a `protocolError`, check the app's implementation |
| `internal` | Unexpected | Log it |

## Revoked certificates and out-of-date revocation lists

Where a trust role is checked against Certificate Revocation Lists
(`revocation`), a refusal for a revoked certificate has
`isCertificateRevoked` set, and one for want of a current list from the
certificate's CA `isNoCurrentCRL`, whatever the `code` (`protocol` for a
credential or a document a `ProximityReader` verified,
`untrustedVerifier` for a Verifier): tell the holder which, and for the
second refresh the lists (`Wallet.refreshCRLs()`) and try again. A held
credential's status says the same: `CredentialStatus.reason` is
`CredentialStatus.Reason.IssuerCertificateRevoked` or
`CredentialStatus.Reason.NoCurrentCRL`.

## Cancel

Every call that waits on the network or the holder is a `suspend`
function: cancel its coroutine, as the holder leaves the screen, say,
and the call returns promptly, throwing `CancellationException`. A
biometric prompt a holder key is showing meanwhile is dismissed:
`AndroidKeystoreKeyStore` cancels its `HolderAuthenticator`'s
coroutine, which `BiometricPromptAuthenticator` answers by cancelling
the prompt. A `KeyStore` of your own dismisses its prompt in
`cancelKeyUse`; one that doesn't implement it holds the call until the
holder answers. A presentation cancelled so sends nothing, and can be
answered again. A `WalletProvider` call in progress has its coroutine
cancelled too.
