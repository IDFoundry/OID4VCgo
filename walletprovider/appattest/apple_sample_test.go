package appattest

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	oid4vci "go.idfoundry.dev/oid4vcgo"
)

// The scheduled attestation-roots job supplies Apple's public validation guide.
// Pin the decoded object, since Apple can edit the surrounding DocC document.
func TestAppleValidationGuide(t *testing.T) {
	path := os.Getenv("APPLE_ATTESTATION_GUIDE")
	if path == "" {
		t.Skip("set APPLE_ATTESTATION_GUIDE to the downloaded Apple DocC guide")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var guide struct {
		PrimaryContentSections []struct{ Content []struct{ Code []string } }
	}
	if err := json.Unmarshal(data, &guide); err != nil {
		t.Fatal(err)
	}
	const digest = "e4ca508153f6619a29d0887eb0ffe19540b9f15c5a6aeccdac26c49affd5f61a"
	var object []byte
	for _, section := range guide.PrimaryContentSections {
		for _, entry := range section.Content {
			for _, line := range entry.Code {
				value, err := base64.StdEncoding.DecodeString(strings.Trim(line, "\""))
				if err != nil {
					continue
				}
				sum := sha256.Sum256(value)
				if hex.EncodeToString(sum[:]) == digest {
					object = value
				}
			}
		}
	}
	if object == nil {
		t.Fatal("pinned Apple attestation missing from guide")
	}
	v := &Verifier{Apps: []string{"1234567890.com.example.myapp"}, Clock: oid4vci.ClockFunc(func() time.Time {
		return time.Date(2026, time.April, 21, 12, 0, 0, 0, time.UTC)
	})}
	// The published object binds the literal challenge. Wallet Provider
	// registrations use its SHA-256 digest, as required by the public API.
	challenge := []byte("example_server_challenge")
	hash := sha256.Sum256(challenge)
	if _, err := v.VerifyAttestation(object, hash[:]); !errors.Is(err, ErrNonce) {
		t.Fatalf("hashed sample challenge: %v", err)
	}
	if _, err := v.VerifyAttestation(object, challenge); !errors.Is(err, ErrConfig) {
		t.Fatalf("short client data hash: %v", err)
	}
	att, err := v.verifyAttestation(object, challenge)
	if err != nil {
		t.Fatal(err)
	}
	want, err := base64.StdEncoding.DecodeString("zgSY9YSD+7TaDXssY6WlOPVS1K3Lmk+pFhlcSWE+ZV0=")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(att.KeyID, want) || att.AppID != v.Apps[0] || att.Environment != EnvironmentProduction {
		t.Fatalf("verified key ID %x, app %s, environment %s", att.KeyID, att.AppID, att.Environment)
	}
}
