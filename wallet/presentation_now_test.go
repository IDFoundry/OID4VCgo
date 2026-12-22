package wallet_test

import (
	"context"
	"testing"
	"time"

	oid4vci "go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/wallet"
)

// PresentCredentials issues each Key Binding JWT at
// PresentationRequest.Clock's time, so a Wallet running a checked or
// corrected clock signs at the time it tells everywhere else; nil is
// time.Now.
func TestPresentCredentials_KeyBindingJWTNow(t *testing.T) {
	f := newHeldSDJWTVC(t)
	req := wallet.PresentationRequest{
		Query: testPresentationQuery(t), Credentials: []wallet.HeldCredential{f.held},
		Audience: "x509_hash:now", Nonce: "now-nonce",
	}
	at := time.Date(2031, 3, 4, 5, 6, 7, 0, time.UTC)
	req.Clock = oid4vci.ClockFunc(func() time.Time { return at })
	vpToken, err := wallet.PresentCredentials(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if iat := vpTokenKeyBindingIat(t, vpToken, "identity_credential"); iat != at.Unix() {
		t.Errorf("iat = %d, want Clock's %d", iat, at.Unix())
	}

	req.Clock = nil
	before := time.Now().Unix()
	if vpToken, err = wallet.PresentCredentials(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	after := time.Now().Unix()
	if iat := vpTokenKeyBindingIat(t, vpToken, "identity_credential"); iat < before || iat > after {
		t.Errorf("without Clock, iat = %d, want time.Now's, in [%d, %d]", iat, before, after)
	}
}
