package statuslist_test

import (
	"testing"

	"go.idfoundry.dev/oid4vcgo/statuslist"
	"go.idfoundry.dev/oid4vcgo/statuslist/statuslisttest"
)

func TestMemoryIndexStoreContract(t *testing.T) {
	statuslisttest.TestIndexStoreContract(t, func(*testing.T) statuslist.IndexStore { return &statuslist.MemoryIndexStore{} })
}
