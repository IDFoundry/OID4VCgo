#!/usr/bin/env bash
# Run from the repository root with one of the Go cryptographic modules in CI.
set -euo pipefail
: "${GOFIPS140:?select the Go cryptographic module version}"
export GOWORK=off
go version
printf 'Go cryptographic module %s\n' "$GOFIPS140"
for module in . mobile sqlstore svglogo examples/passport-vdc; do
  (cd "$module" && GODEBUG=fips140=on go build ./...)
done

export GODEBUG=fips140=only
go test -count=1 ./sealing ./internal/hkdf
go test -count=1 -run '^TestX448KeyAndApprovalPolicy$' ./proximity
go test -count=1 -run '^(TestEncryptDecryptRoundTrip|TestDecryptOpenID4VPSection83|TestConcatKDF_RFC7518AppendixC)$' ./internal/jwe
go test -count=1 -run '^TestOfferStorageFIPSOnly$' ./issuer
go test -count=1 -run '^(TestDerivedIdentifiersForP256|TestCertificateAndCRLAlgorithmPolicy)$' ./internal/certchain ./internal/x509sig
go test -count=1 -run '^TestResponseEncryptionRoundTrip$' ./wallet
go test -count=1 -run '^TestTransactions_DCAPIEncryptedWalletError$' ./verifier
go test -count=1 -run '^TestProductionAssurance_SealedStores$' ./walletflow
(cd sqlstore && go test -count=1 -run '^(TestSealContextRecordFormats|TestRotatingSealerContract)$' ./...)
if [[ "$GOFIPS140" == v1.26.0 ]]; then
  go test -count=1 -run '^TestMultipazAnnexCResponse$' ./mdocdcapi
fi
