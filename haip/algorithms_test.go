package haip_test

import (
	"testing"

	"go.idfoundry.dev/oid4vcgo/haip"
	"go.idfoundry.dev/oid4vcgo/internal/cose"
	"go.idfoundry.dev/oid4vcgo/internal/jose"
)

func TestRecommendedAlgorithms(t *testing.T) {
	if haip.RecommendedJOSEAlgorithm != jose.ES256 {
		t.Errorf("RecommendedJOSEAlgorithm = %v, want %v", haip.RecommendedJOSEAlgorithm, jose.ES256)
	}
	if haip.RecommendedCOSEAlgorithm != cose.ES256 {
		t.Errorf("RecommendedCOSEAlgorithm = %v, want %v", haip.RecommendedCOSEAlgorithm, cose.ES256)
	}
}
