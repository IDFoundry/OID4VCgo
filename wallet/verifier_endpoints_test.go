package wallet_test

import (
	"crypto/x509"
	"testing"

	"go.idfoundry.dev/oid4vcgo/wallet"
)

func TestVerifierDNSNames(t *testing.T) {
	leaf := &x509.Certificate{DNSNames: []string{"reader.example"}}
	good := wallet.VerifierEndpoints{RequestURI: "https://reader.example/request", ResponseURI: "https://READER.example:8443/post", RedirectURI: "https://reader.example/result"}
	if err := wallet.VerifierDNSNames(t.Context(), leaf, good); err != nil {
		t.Fatal(err)
	}
	for _, ep := range []wallet.VerifierEndpoints{
		{RequestURI: "https://other.example/request"}, {ResponseURI: "https://other.example/post"},
		{RedirectURI: "custom:/return"}, {Origin: "android:apk-key-hash:origin"}, {ExpectedOrigins: []string{"https://other.example"}},
	} {
		if err := wallet.VerifierDNSNames(t.Context(), leaf, ep); err == nil {
			t.Errorf("accepted %+v", ep)
		}
	}
}
