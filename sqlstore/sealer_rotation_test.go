package sqlstore_test

import (
	"testing"

	fapistore "go.idfoundry.dev/fapigo/sqlstore"
	"go.idfoundry.dev/oid4vcgo/sealing"
	"go.idfoundry.dev/oid4vcgo/sealing/sealingtest"
)

func TestRotatingSealerContract(t *testing.T) {
	oldKey, newKey := testSealer(t), testSealer(t)
	sealingtest.TestSealerRotation(t, oldKey, newKey, func(primary, secondary sealing.Sealer) (sealing.Sealer, error) {
		return fapistore.RotatingSealer(primary, secondary)
	})
	rotating, err := fapistore.RotatingSealer(newKey, oldKey)
	if err != nil {
		t.Fatal(err)
	}
	sealingtest.TestSealerContract(t, rotating)
}
