#!/bin/sh
# Runs the demo wallet on an iOS Simulator against the passport-vdc demo
# (examples/passport-vdc: `go run ./cmd/demo` there first). Makes the
# Simulator trust the demo's TLS certificate, and launches the app with
# the demo's trust anchors and Wallet Provider. Then upload a passport on
# the issuer page, and open its offer link in the Simulator:
#
#   xcrun simctl openurl booted '<openid-credential-offer://… link>'
#
#   ./run-passport-vdc.sh [simulator-id-or-name]   (default: iPhone 16)
#
# Approve on the issuer's page with the confirmation code, or for a
# pre-authorized code offer enter its PIN in the app.
set -eu
cd "$(dirname "$0")"
DEVICE="${1:-iPhone 16}"
STATE="${STATE:-../../../examples/passport-vdc/.demo-state}"
for f in tls-cert.pem issuer-ca.pem credential-issuers verifier-ca.pem; do
	[ -s "$STATE/$f" ] || { echo "no $STATE/$f: run the passport-vdc demo first" >&2; exit 1; }
done

../../build-xcframework.sh
xcrun simctl boot "$DEVICE" 2>/dev/null || true
xcrun simctl bootstatus "$DEVICE" -b >/dev/null
xcrun simctl keychain "$DEVICE" add-root-cert "$STATE/tls-cert.pem"

case "$DEVICE" in
*-*-*-*-*) DEST="id=$DEVICE" ;;
*) DEST="platform=iOS Simulator,name=$DEVICE" ;;
esac
BUILD="$(mktemp -d)"
trap 'rm -rf "$BUILD"' EXIT
xcodebuild build -project DemoWallet.xcodeproj -scheme DemoWallet -destination "$DEST" -derivedDataPath "$BUILD" -quiet
xcrun simctl install "$DEVICE" "$BUILD/Build/Products/Debug-iphonesimulator/DemoWallet.app"

# The demo's registration of its wallet (examples/passport-vdc/cmd/demo).
CONFIG="$(python3 - "$STATE" <<'PY'
import json, pathlib, sys
state = pathlib.Path(sys.argv[1])
# The trust roles checked against the demo's CRLs: the issuer CA's
# (credentials and their status lists), the verifier CA's, the mdoc
# reader CA's and the registrar CA's.
REVOCATION = ["issuer", "status", "verifier"]
if (state / "mdoc-reader-ca.pem").exists():
    REVOCATION.append("mdoc_reader")
if (state / "registrar-ca.pem").exists():
    REVOCATION.append("registrar")
config = {
    "wallet": {
        "client_id": "passport-vdc-wallet",
        "redirect_uri": "dev.idfoundry.oid4vcgo.demowallet:/callback",
        "issuer_roots": (state / "issuer-ca.pem").read_text(),
        # The demo's issuer, the only one whose offers the app takes: an
        # offer naming another is refused before the holder is asked for
        # a PIN. cmd/demo writes it, local or behind a tunnel.
        "credential_issuers": (state / "credential-issuers").read_text().split(),
        "verifier_roots": (state / "verifier-ca.pem").read_text(),
        # The registrar of the verifier relying parties: the app shows
        # their registrations, and warns when one asks for more.
        "registrar_roots": (state / "registrar-ca.pem").read_text() if (state / "registrar-ca.pem").exists() else "",
        "development": True,
        # Credentials from a passport kept for refresh come with a
        # refresh token, so the app can fetch fresh copies.
        "batch_size": 1,
        "request_refresh": True,
        # Readers in person (and org-iso-mdoc requests) are recognized by
        # the mdoc reader CA of the demo.
        "mdoc_reader_roots": (state / "mdoc-reader-ca.pem").read_text() if (state / "mdoc-reader-ca.pem").exists() else "",
        # The demo's CAs publish CRLs at the distribution points their
        # certificates name, over https on 127.0.0.1, which the
        # Simulator trusts (its keychain has the demo's certificate): the
        # app fetches them (RefreshCRLs) and checks each role's
        # certificates against them.
        "revocation": REVOCATION,
        "crl_distribution_points_from_roots": True,
        "crl_require_https": True,
        # A status list signed over a day ago is refused, as production
        # requires a bound: the demo's issuer signs its lists every
        # minute.
        "status_max_age_seconds": 86400,
    },
    "provider_url": "https://127.0.0.1:6443",
}
# Reader mode identity: the in-person reader of the verifier, its key
# then its chain (a demo shortcut: a real reader keeps its key on the device).
reader_file = state / "mdoc-reader.pem"
if reader_file.exists():
    text = reader_file.read_text()
    end = "-----END PRIVATE KEY-----"
    key, chain = text.split(end, 1)
    config["reader"] = {
        "issuer_roots": (state / "issuer-ca.pem").read_text(),
        "reader_key": key + end + "\n",
        "reader_chain": chain.lstrip(),
        # Documents' signers, and their status lists', are checked
        # against the issuer CA's CRL. A development reader, to fetch it
        # from 127.0.0.1.
        "revocation": ["issuer", "status"],
        "crl_distribution_points_from_roots": True,
        "crl_require_https": True,
        "development": True,
    }
print(json.dumps(config))
PY
)"
xcrun simctl terminate "$DEVICE" dev.idfoundry.oid4vcgo.demowallet 2>/dev/null || true
SIMCTL_CHILD_OID4VC_DEMO_CONFIG="$CONFIG" xcrun simctl launch "$DEVICE" dev.idfoundry.oid4vcgo.demowallet
