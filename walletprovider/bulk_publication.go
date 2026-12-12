package walletprovider

import (
	"context"
	"sync"
	"time"

	"go.idfoundry.dev/oid4vcgo/statuslist"
)

type publicationBatchKey struct{}

type publicationBatch struct {
	lists   *statusLists
	mu      sync.Mutex
	changed map[string]struct{}
	timer   *time.Timer
	closed  bool
}

// A bulk call can write one list many times. Share one publication update
// per list and interval across its workers, and publish final or partial
// progress before the call returns.
func (l *statusLists) batchInvalidations(ctx context.Context) (context.Context, func()) {
	b := &publicationBatch{lists: l, changed: make(map[string]struct{})}
	return context.WithValue(ctx, publicationBatchKey{}, b), func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		b.closed = true
		if b.timer != nil {
			b.timer.Stop()
		}
		b.flush()
	}
}

func (l *statusLists) statusChanged(ctx context.Context, uri string) {
	b, _ := ctx.Value(publicationBatchKey{}).(*publicationBatch)
	if b == nil || b.lists != l {
		l.invalidate(uri)
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		l.invalidate(uri)
		return
	}
	b.changed[uri] = struct{}{}
	if b.timer == nil {
		b.timer = time.AfterFunc(statuslist.DefaultTokensCheck, func() {
			b.mu.Lock()
			defer b.mu.Unlock()
			b.flush()
		})
	}
}

func (b *publicationBatch) flush() {
	for uri := range b.changed {
		b.lists.invalidate(uri)
	}
	clear(b.changed)
	b.timer = nil
}
