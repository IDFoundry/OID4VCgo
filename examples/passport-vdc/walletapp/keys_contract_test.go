package walletapp

import (
	"testing"

	"go.idfoundry.dev/oid4vcgo/walletflow"
	"go.idfoundry.dev/oid4vcgo/walletflow/storetest"
)

// The demo's software KeyStore meets walletflow's KeyStore contract.
func TestSoftwareKeysContract(t *testing.T) {
	storetest.TestKeyStoreContract(t, func() walletflow.KeyStore { return newSoftwareKeys() })
}
