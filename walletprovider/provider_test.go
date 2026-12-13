package walletprovider_test

import (
	"bytes"
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"io"
	"log/slog"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"go.idfoundry.dev/oid4vcgo/attestation"
	"go.idfoundry.dev/oid4vcgo/internal/jose"
	"go.idfoundry.dev/oid4vcgo/internal/testcert"
	"go.idfoundry.dev/oid4vcgo/walletprovider"
	"go.idfoundry.dev/oid4vcgo/walletprovider/androidkey"
	"go.idfoundry.dev/oid4vcgo/walletprovider/appattest"
	"go.idfoundry.dev/oid4vcgo/walletprovider/walletprovidertest"
)

func TestNewRefuses(t *testing.T) {
	type mutation = func(*testing.T, *walletprovider.Config, *walletprovider.Dependencies)
	leafWith := func(tmpl *x509.Certificate) mutation {
		return func(t *testing.T, _ *walletprovider.Config, d *walletprovider.Dependencies) {
			ca, caKey := testcert.CA(t, "CA")
			leaf, key := testcert.Issue(t, tmpl, ca, caKey)
			d.Signer, d.Chain = key, []*x509.Certificate{leaf}
		}
	}
	// underProduction is a production provider, its stores sealed, with
	// evidence as its verifiers.
	underProduction := func(evidence ...walletprovider.EvidenceVerifier) mutation {
		return func(_ *testing.T, c *walletprovider.Config, d *walletprovider.Dependencies) {
			c.Assurance = walletprovider.AssuranceProduction
			sealAll(d)
			d.Evidence = evidence
		}
	}
	id, _ := url.Parse(identifier)
	cases := []struct {
		name   string
		mutate mutation
		want   string
	}{
		{"no identifier", func(_ *testing.T, c *walletprovider.Config, _ *walletprovider.Dependencies) { c.Identifier = "" }, "Identifier"},
		{"http identifier", func(_ *testing.T, c *walletprovider.Config, _ *walletprovider.Dependencies) {
			c.Identifier = "http://provider.example"
		}, "Identifier"},
		{"no client IDs", func(_ *testing.T, c *walletprovider.Config, _ *walletprovider.Dependencies) { c.ClientIDs = nil }, "ClientIDs"},
		{"empty client ID", func(_ *testing.T, c *walletprovider.Config, _ *walletprovider.Dependencies) {
			c.ClientIDs = []string{""}
		}, "ClientIDs"},
		{"http status list", func(_ *testing.T, c *walletprovider.Config, _ *walletprovider.Dependencies) {
			c.StatusListBaseURI = "http://provider.example/status"
		}, "StatusListBaseURI"},
		{"status list base with a query", func(_ *testing.T, c *walletprovider.Config, _ *walletprovider.Dependencies) {
			c.StatusListBaseURI = "https://provider.example/status?list=1"
		}, "StatusListBaseURI"},
		{"status list base with an empty query", func(_ *testing.T, c *walletprovider.Config, _ *walletprovider.Dependencies) {
			c.StatusListBaseURI = "https://provider.example/status?"
		}, "StatusListBaseURI"},
		{"status list base ending in a slash", func(_ *testing.T, c *walletprovider.Config, _ *walletprovider.Dependencies) {
			c.StatusListBaseURI = "https://provider.example/status/"
		}, "StatusListBaseURI"},
		{"status list period shorter than a Wallet Attestation", func(_ *testing.T, c *walletprovider.Config, _ *walletprovider.Dependencies) {
			c.WalletAttestationTTL, c.StatusListPeriod = 3*time.Hour, 2*time.Hour
		}, "StatusListPeriod"},
		{"status list period shorter than a Key Attestation", func(_ *testing.T, c *walletprovider.Config, _ *walletprovider.Dependencies) {
			c.KeyAttestationTTL, c.StatusListPeriod = 12*time.Hour, 6*time.Hour
		}, "StatusListPeriod"},
		{"status list period over a year", func(_ *testing.T, c *walletprovider.Config, _ *walletprovider.Dependencies) {
			c.StatusListPeriod = walletprovider.MaxStatusListPeriod + time.Second
		}, "StatusListPeriod"},
		{"status list period not whole seconds", func(_ *testing.T, c *walletprovider.Config, _ *walletprovider.Dependencies) {
			c.StatusListPeriod = 3*time.Hour + time.Millisecond
		}, "StatusListPeriod"},
		{"instance key retention under three periods", func(_ *testing.T, c *walletprovider.Config, _ *walletprovider.Dependencies) {
			c.StatusListPeriod, c.InstanceKeyRetention = 30*24*time.Hour, 89*24*time.Hour
		}, "InstanceKeyRetention"},
		{"instance key retention over the maximum", func(_ *testing.T, c *walletprovider.Config, _ *walletprovider.Dependencies) {
			c.InstanceKeyRetention = walletprovider.MaxInstanceKeyRetention + time.Second
		}, "InstanceKeyRetention"},
		{"negative instance key retention", func(_ *testing.T, c *walletprovider.Config, _ *walletprovider.Dependencies) {
			c.InstanceKeyRetention = -time.Hour
		}, "InstanceKeyRetention"},
		{"http wallet link", func(_ *testing.T, c *walletprovider.Config, _ *walletprovider.Dependencies) {
			c.WalletLink = "http://wallet.example"
		}, "WalletLink"},
		{"wallet attestation for days", func(_ *testing.T, c *walletprovider.Config, _ *walletprovider.Dependencies) {
			c.WalletAttestationTTL = 72 * time.Hour
		}, "WalletAttestationTTL"},
		{"key attestation for days", func(_ *testing.T, c *walletprovider.Config, _ *walletprovider.Dependencies) {
			c.KeyAttestationTTL = 72 * time.Hour
		}, "KeyAttestationTTL"},
		{"long challenges", func(_ *testing.T, c *walletprovider.Config, _ *walletprovider.Dependencies) {
			c.ChallengeTTL = time.Hour
		}, "ChallengeTTL"},
		{"list size not a multiple of 4", func(_ *testing.T, c *walletprovider.Config, _ *walletprovider.Dependencies) {
			c.StatusListSize = 1023
		}, "StatusListSize"},
		{"no platforms", func(_ *testing.T, c *walletprovider.Config, _ *walletprovider.Dependencies) { c.Policy.Platforms = nil }, "Platforms"},
		{"platform without levels", func(_ *testing.T, c *walletprovider.Config, _ *walletprovider.Dependencies) {
			c.Policy.Platforms[walletprovider.PlatformIOS] = walletprovider.PlatformPolicy{}
		}, "SecurityLevels"},
		{"user authentication claimed unconditionally", func(_ *testing.T, c *walletprovider.Config, _ *walletprovider.Dependencies) {
			c.Policy.KeyStorage = append(c.Policy.KeyStorage, walletprovider.KeyStorageRule{
				Platform: walletprovider.PlatformAndroid, SecurityLevel: walletprovider.SecurityLevelTEE,
				UserAuthenticationLevels: []attestation.AttackPotentialResistance{attestation.ISO18045High},
			})
		}, "without requiring"},
		{"rule claiming nothing", func(_ *testing.T, c *walletprovider.Config, _ *walletprovider.Dependencies) {
			c.Policy.KeyStorage = []walletprovider.KeyStorageRule{{Platform: walletprovider.PlatformIOS, SecurityLevel: walletprovider.SecurityLevelSecureEnclave}}
		}, "claims nothing"},
		{"no evidence verifiers", func(_ *testing.T, _ *walletprovider.Config, d *walletprovider.Dependencies) { d.Evidence = nil }, "nothing is attested without platform evidence"},
		{"duplicate evidence kind", func(_ *testing.T, _ *walletprovider.Config, d *walletprovider.Dependencies) {
			d.Evidence = append(d.Evidence, walletprovidertest.FakeVerifier{})
		}, "more than once"},
		{"no instance store", func(_ *testing.T, _ *walletprovider.Config, d *walletprovider.Dependencies) { d.Instances = nil }, "Instances"},
		{"typed nil instance store", func(_ *testing.T, _ *walletprovider.Config, d *walletprovider.Dependencies) {
			d.Instances = (*walletprovider.MemoryInstanceStore)(nil)
		}, "Instances"},
		{"no instance key store", func(_ *testing.T, _ *walletprovider.Config, d *walletprovider.Dependencies) { d.InstanceKeys = nil }, "InstanceKeys"},
		{"no challenge store", func(_ *testing.T, _ *walletprovider.Config, d *walletprovider.Dependencies) { d.Challenges = nil }, "Challenges"},
		{"no index store", func(_ *testing.T, _ *walletprovider.Config, d *walletprovider.Dependencies) { d.StatusIndices = nil }, "StatusIndices"},
		{"no signer", func(_ *testing.T, _ *walletprovider.Config, d *walletprovider.Dependencies) { d.Signer = nil }, "Signer"},
		{"no chain", func(_ *testing.T, _ *walletprovider.Config, d *walletprovider.Dependencies) { d.Chain = nil }, "Chain"},
		{"chain of another key", func(t *testing.T, _ *walletprovider.Config, d *walletprovider.Dependencies) {
			d.Signer = newKey(t)
		}, "isn't the signer's"},
		{"self-signed signer", func(t *testing.T, _ *walletprovider.Config, d *walletprovider.Dependencies) {
			leaf, key := testcert.SelfSignedLeaf(t, "Wallet Provider")
			d.Signer, d.Chain = key, []*x509.Certificate{leaf}
		}, "self-signed"},
		{"chain with the anchor", func(t *testing.T, _ *walletprovider.Config, d *walletprovider.Dependencies) {
			ca, caKey := testcert.CA(t, "CA")
			leaf, key := testcert.Issue(t, &x509.Certificate{Subject: pkix.Name{CommonName: "WP"}, URIs: []*url.URL{id}}, ca, caKey)
			d.Signer, d.Chain = key, []*x509.Certificate{leaf, ca}
		}, "trust anchor"},
		{"signer certificate not naming the identifier", leafWith(&x509.Certificate{Subject: pkix.Name{CommonName: "WP"}}), "URI subject alternative name"},
		{"signer certificate for TLS", leafWith(&x509.Certificate{
			Subject: pkix.Name{CommonName: "WP"}, URIs: []*url.URL{id}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}), "extended key usage"},
		{"signer certificate not for signing", leafWith(&x509.Certificate{
			Subject: pkix.Name{CommonName: "WP"}, URIs: []*url.URL{id}, KeyUsage: x509.KeyUsageKeyEncipherment,
		}), "digital signatures"},
		{"expired signer certificate", leafWith(&x509.Certificate{
			Subject: pkix.Name{CommonName: "WP"}, URIs: []*url.URL{id},
			NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: time.Now().Add(-24 * time.Hour),
		}), "isn't valid now"},
		{"unsealed stores required sealed", func(_ *testing.T, c *walletprovider.Config, _ *walletprovider.Dependencies) {
			c.RequireSealedStore = true
		}, "Instances doesn't seal"},
		{"one unsealed store required sealed", func(_ *testing.T, c *walletprovider.Config, d *walletprovider.Dependencies) {
			c.RequireSealedStore = true
			sealAll(d)
			d.Challenges = d.Challenges.(sealedChallenges).ChallengeStore
		}, "Challenges doesn't seal"},
		{"a store saying it doesn't seal", func(_ *testing.T, c *walletprovider.Config, d *walletprovider.Dependencies) {
			c.RequireSealedStore = true
			sealAll(d)
			d.InstanceKeys = sealedInstanceKeys{d.InstanceKeys, false}
		}, "InstanceKeys doesn't seal"},
		{"an unknown assurance level", func(_ *testing.T, c *walletprovider.Config, _ *walletprovider.Dependencies) {
			c.Assurance = walletprovider.AssuranceProduction + 1
		}, "Assurance"},
		{"FakeVerifier under production", func(_ *testing.T, c *walletprovider.Config, _ *walletprovider.Dependencies) {
			c.Assurance = walletprovider.AssuranceProduction
		}, `Evidence[0] (Kind "fake") is, or embeds, walletprovidertest.FakeVerifier`},
		{"a pointer to FakeVerifier under production", func(_ *testing.T, c *walletprovider.Config, d *walletprovider.Dependencies) {
			c.Assurance = walletprovider.AssuranceProduction
			d.Evidence = []walletprovider.EvidenceVerifier{&walletprovidertest.FakeVerifier{}}
		}, "walletprovidertest.FakeVerifier"},
		{"a type embedding FakeVerifier under production", func(_ *testing.T, c *walletprovider.Config, d *walletprovider.Dependencies) {
			c.Assurance = walletprovider.AssuranceProduction
			d.Evidence = []walletprovider.EvidenceVerifier{embeddedFake{iosVerifier()}}
		}, `Evidence[0] (Kind "ios-app-attest") is, or embeds, walletprovidertest.FakeVerifier`},
		{"unsealed stores under production", func(_ *testing.T, c *walletprovider.Config, d *walletprovider.Dependencies) {
			c.Assurance = walletprovider.AssuranceProduction
			d.Evidence = withoutFakes(d.Evidence)
		}, "AssuranceProduction requires sealed stores, and Instances doesn't seal"},
		{"unsealed stores required sealed, UnsealedStores or not", func(_ *testing.T, c *walletprovider.Config, d *walletprovider.Dependencies) {
			c.Assurance, c.UnsealedStores, c.RequireSealedStore = walletprovider.AssuranceProduction, true, true
			d.Evidence = withoutFakes(d.Evidence)
		}, "RequireSealedStore is set, and Instances doesn't seal"},
		{"a verifier refusing production", underProduction(checkedVerifier{refuse: true}), `Evidence[0] (Kind "checked"): refused under production`},
		{"App Attest development builds under production", underProduction(appattest.EvidenceVerifier{
			Verifier: &appattest.Verifier{Apps: []string{iosApp}, AllowDevelopment: true},
		}), "appattest: verifier misconfigured: the Verifier sets AllowDevelopment"},
		{"Google's status list on loopback under production", underProduction(androidkey.EvidenceVerifier{
			Verifier: &androidkey.Verifier{Revocation: &androidkey.StatusSource{AllowLoopback: true}},
		}), "androidkey: verifier misconfigured: the Verifier's Revocation is a StatusSource with AllowLoopback"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := &clock{t: time.Now()}
			cfg, deps := baseConfig(), baseDeps(t, c)
			tc.mutate(t, &cfg, &deps)
			_, err := walletprovider.New(cfg, deps)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("New = %v, want an error mentioning %q", err, tc.want)
			}
		})
	}
}

// embeddedFake is a verifier of the integrator's own built on
// FakeVerifier.
type embeddedFake struct {
	walletprovidertest.FakeVerifier
}

// withoutFakes is evidence without the harness's FakeVerifiers, which
// AssuranceProduction refuses.
func withoutFakes(evidence []walletprovider.EvidenceVerifier) []walletprovider.EvidenceVerifier {
	return slices.DeleteFunc(slices.Clone(evidence), func(v walletprovider.EvidenceVerifier) bool {
		_, fake := v.(walletprovidertest.FakeVerifier)
		return fake
	})
}

// checkedVerifier is an evidence verifier that checks its
// configuration (walletprovider.ConfigurationCheck): it records the
// level it's checked at in got, if set, and refuses production when
// refuse is set.
type checkedVerifier struct {
	got    *walletprovider.AssuranceLevel
	refuse bool
}

func (checkedVerifier) Kind() string { return "checked" }

func (checkedVerifier) Verify(context.Context, walletprovider.EvidenceInput) (walletprovider.VerifiedEvidence, error) {
	return walletprovider.VerifiedEvidence{}, errors.New("checkedVerifier verifies nothing")
}

func (v checkedVerifier) CheckConfiguration(level walletprovider.AssuranceLevel) error {
	if v.got != nil {
		*v.got = level
	}
	if v.refuse && level == walletprovider.AssuranceProduction {
		return errors.New("refused under production")
	}
	return nil
}

// TestNewAssurance: AssuranceDevelopment, like a zero Assurance, takes
// FakeVerifier, unsealed stores and the evidence verifiers' development
// settings; AssuranceProduction takes the other verifiers, androidkey's
// AllowUncheckedLegacyEvidence among their settings, with sealed
// stores, or unsealed ones under UnsealedStores. Each verifier's
// ConfigurationCheck is called with the provider's level.
func TestNewAssurance(t *testing.T) {
	for _, c := range []struct {
		name     string
		level    walletprovider.AssuranceLevel
		kind     string // a registration's evidence
		devFlags bool   // the verifiers' development settings
		mutate   func(*walletprovider.Config, *walletprovider.Dependencies)
	}{
		{"zero", 0, kindFake, true, nil},
		{"development", walletprovider.AssuranceDevelopment, kindFake, true, nil},
		{"production, sealed", walletprovider.AssuranceProduction, kindTEE, false, func(_ *walletprovider.Config, d *walletprovider.Dependencies) { sealAll(d) }},
		{"production, UnsealedStores", walletprovider.AssuranceProduction, kindTEE, false, func(c *walletprovider.Config, _ *walletprovider.Dependencies) { c.UnsealedStores = true }},
	} {
		t.Run(c.name, func(t *testing.T) {
			var checked walletprovider.AssuranceLevel
			var logs bytes.Buffer
			h := newHarness(t, func(cfg *walletprovider.Config, d *walletprovider.Dependencies) {
				cfg.Assurance = c.level
				d.Logger = slog.New(slog.NewTextHandler(&logs, nil))
				if c.level == walletprovider.AssuranceProduction {
					d.Evidence = withoutFakes(d.Evidence)
					d.Instances = struct{ walletprovider.InstanceStore }{d.Instances}
					d.InstanceKeys = struct {
						walletprovider.InstanceKeyStore
					}{d.InstanceKeys}
					d.StatusIndices = testPersistentIndices{d.StatusIndices}
					d.StatusListPeriods = &testPeriodStore{}
				}
				d.Evidence = append(d.Evidence, checkedVerifier{got: &checked},
					appattest.EvidenceVerifier{Verifier: &appattest.Verifier{Apps: []string{iosApp}, AllowDevelopment: c.devFlags}},
					androidkey.EvidenceVerifier{
						Verifier: &androidkey.Verifier{
							Apps:       []androidkey.AllowedApp{{Package: androidApp, SigningCertificateDigests: [][]byte{make([]byte, 32)}}},
							Revocation: &androidkey.StatusSource{AllowLoopback: c.devFlags},
						},
						AllowUncheckedLegacyEvidence: true,
					})
				if c.mutate != nil {
					c.mutate(cfg, d)
				}
			})
			if c.level == walletprovider.AssuranceProduction {
				// The Android test adapter delegates to simulated evidence.
				if _, _, err := h.tryRegister(c.kind); !errors.Is(err, walletprovider.ErrEvidenceRejected) {
					t.Fatalf("production registration with simulated evidence = %v", err)
				}
			} else {
				h.register(c.kind)
			}
			if got := h.p.Assurance(); got != max(c.level, walletprovider.AssuranceDevelopment) {
				t.Errorf("effective assurance %d", got)
			}
			if zero := c.level == 0; strings.Contains(logs.String(), "Config.Assurance is unset") != zero ||
				zero && (!strings.Contains(logs.String(), c.kind) || !strings.Contains(logs.String(), "InstanceKeys")) {
				t.Errorf("startup assurance log: %s", logs.String())
			}
			if want := max(c.level, walletprovider.AssuranceDevelopment); checked != want {
				t.Fatalf("CheckConfiguration was called with level %d, want %d", checked, want)
			}
		})
	}
}

// The stores, saying they seal their records (sealing.Store).
type (
	sealedInstances    struct{ walletprovider.InstanceStore }
	sealedInstanceKeys struct {
		walletprovider.InstanceKeyStore
		seals bool
	}
	sealedChallenges struct{ walletprovider.ChallengeStore }
)

func (sealedInstances) SealsRecords() bool      { return true }
func (s sealedInstanceKeys) SealsRecords() bool { return s.seals }
func (sealedChallenges) SealsRecords() bool     { return true }

func sealAll(d *walletprovider.Dependencies) {
	d.Instances = sealedInstances{d.Instances}
	d.InstanceKeys = sealedInstanceKeys{d.InstanceKeys, true}
	d.Challenges = sealedChallenges{d.Challenges}
}

// TestNewRequireSealedStore: RequireSealedStore accepts stores that
// all say they seal their records.
func TestNewRequireSealedStore(t *testing.T) {
	newHarness(t, func(c *walletprovider.Config, d *walletprovider.Dependencies) {
		c.RequireSealedStore = true
		sealAll(d)
	})
}

func TestNewAcceptsAnIntermediate(t *testing.T) {
	ca, caKey := testcert.CA(t, "Root")
	inter, interKey := testcert.Intermediate(t, "Intermediate", ca, caKey)
	id, _ := url.Parse(identifier)
	leaf, key := testcert.Issue(t, &x509.Certificate{Subject: pkix.Name{CommonName: "WP"}, URIs: []*url.URL{id}}, inter, interKey)
	h := newHarness(t, func(_ *walletprovider.Config, d *walletprovider.Dependencies) {
		d.Signer, d.Chain = key, []*x509.Certificate{leaf, inter}
	})
	in, _ := h.register(kindFake)
	jwt, err := h.walletAttestation(in.ID, &newKey(t).PublicKey, kindFake)
	if err != nil {
		t.Fatal(err)
	}
	header, _, err := jose.DecodeUnverified(jwt)
	if err != nil {
		t.Fatal(err)
	}
	want := []any{base64.StdEncoding.EncodeToString(leaf.Raw), base64.StdEncoding.EncodeToString(inter.Raw)}
	if !reflect.DeepEqual(header["x5c"], want) {
		t.Fatalf("x5c is %v, want the signer's certificate and the intermediate", header["x5c"])
	}
}

// failingReader fails every read.
type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

func TestChallengeRandomFailure(t *testing.T) {
	h := newHarness(t, func(_ *walletprovider.Config, d *walletprovider.Dependencies) { d.Random = failingReader{} })
	if _, err := h.p.Challenge(t.Context(), walletprovider.PurposeInstance); err == nil {
		t.Fatal("Challenge succeeded without randomness")
	}
}
