package wallet_test

import (
	"strings"
	"testing"

	"go.idfoundry.dev/oid4vcgo/wallet"
)

func TestError_Error(t *testing.T) {
	withDescription := &wallet.Error{HTTPStatus: 400, Code: "invalid_proof", Description: "proof is expired"}
	if !strings.Contains(withDescription.Error(), "invalid_proof") || !strings.Contains(withDescription.Error(), "proof is expired") {
		t.Errorf("Error() = %q, want it to mention code and description", withDescription.Error())
	}

	withoutDescription := &wallet.Error{HTTPStatus: 400, Code: "invalid_proof"}
	if !strings.Contains(withoutDescription.Error(), "invalid_proof") {
		t.Errorf("Error() = %q, want it to mention code", withoutDescription.Error())
	}
}

func TestErrorWithoutProtocolCode(t *testing.T) {
	for _, endpoint := range []wallet.Endpoint{wallet.EndpointToken, wallet.EndpointCredential, wallet.EndpointNotification} {
		e := &wallet.Error{Endpoint: endpoint, HTTPStatus: 502, Description: "upstream response"}
		if got, want := e.Error(), "wallet: "+string(endpoint)+" error response: HTTP 502"; got != want {
			t.Errorf("Error() = %q, want %q", got, want)
		}
	}
}
