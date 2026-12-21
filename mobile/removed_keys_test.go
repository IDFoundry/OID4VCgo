package mobile

import (
	"errors"
	"strings"
	"testing"
)

// The configuration keys that did nothing, require_mdl_signer_eku (a
// reader's) and proof_key_by_index (a Wallet's), went at ABI 20: a
// configuration naming one is refused as naming an unknown key, with
// invalid_input, as any misspelled option is.
func TestRemovedKeysAreUnknown(t *testing.T) {
	var reader proximityReaderConfig
	err := decodeConfig(`{"development":true,"require_mdl_signer_eku":true}`, &reader)
	if err == nil || !strings.Contains(err.Error(), `unknown key "require_mdl_signer_eku"`) {
		t.Errorf("reader require_mdl_signer_eku: %v, want unknown key", err)
	}
	var e *Error
	if _, err := NewProximityReader(`{"development":true,"require_mdl_signer_eku":false}`, newGoKeyStore()); !errors.As(err, &e) || e.Code != CodeInvalidInput {
		t.Errorf("NewProximityReader with require_mdl_signer_eku: %v, want %s", err, CodeInvalidInput)
	}
	var wallet config
	err = decodeConfig(`{"development":true,"proof_key_by_index":true}`, &wallet)
	if err == nil || !strings.Contains(err.Error(), `unknown key "proof_key_by_index"`) {
		t.Errorf("wallet proof_key_by_index: %v, want unknown key", err)
	}
}
