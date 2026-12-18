package main

import (
	"errors"
	"fmt"
	"testing"

	"go.idfoundry.dev/fapigo/client"

	"go.idfoundry.dev/oid4vcgo/wallet"
)

func TestErrorResponse(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want string
	}{
		{"wrapped wallet error", fmt.Errorf("walletflow: credential: %w",
			&wallet.Error{Code: "invalid_proof", Description: "bad proof"}), "invalid_proof: bad proof"},
		{"code alone", &wallet.Error{Code: "invalid_nonce"}, "invalid_nonce"},
		{"no error response", &wallet.Error{HTTPStatus: 502}, ""},
		{"a client error raised before any response", fmt.Errorf("walletflow: token: %w", &client.Error{}), ""},
		{"the wallet's own error", errors.New("is invalid: wallet: verify issued credential"), ""},
	} {
		if got := errorResponse(tc.err); got != tc.want {
			t.Errorf("%s: errorResponse = %q, want %q", tc.name, got, tc.want)
		}
	}
}
