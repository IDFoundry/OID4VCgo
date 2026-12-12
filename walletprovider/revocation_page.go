package walletprovider

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"go.idfoundry.dev/oid4vcgo/statuslist"
)

// RevocationBatch sets the starting cursor and bounds one RevokeWherePage call.
// An empty After starts at the beginning. Limit defaults to 100 and is at most
// 1,000. Workers defaults to 4 and is at most 16.
type RevocationBatch struct {
	After   string
	Limit   int
	Workers int
}

// RevocationPage records completed work. After is safe to checkpoint even on
// error. Revoked includes every revocation completed by this call. Done is
// true when a successful page reached the end of the store.
type RevocationPage struct {
	After   string
	Revoked int
	Done    bool
}

// RevokeWherePage reads one page of instances in ID order and calls match
// serially. A failed page read is retried up to twice, subject to ctx.
// Matching instances are revoked with bounded concurrency. A store failure
// for a match is retried up to twice with a fresh read of that instance. On a
// failure, retry from the returned After to include the first failed instance.
// Completed revocations keep their reason. A persistent refusal rule covers
// registrations made behind the cursor while a job is running.
func (p *Provider) RevokeWherePage(ctx context.Context, batch RevocationBatch, match func(Instance) bool, reason string) (out RevocationPage, outcomeErr error) {
	defer func() { p.deps.Audit.Emit(ctx, "provider.revoke_page", "", p.now(), out.Revoked, outcomeErr == nil) }()
	result := RevocationPage{After: batch.After}
	if batch.Limit == 0 {
		batch.Limit = listPageSize
	}
	if batch.Workers == 0 {
		batch.Workers = 4
	}
	if match == nil || batch.Limit < 1 || batch.Limit > 1000 || batch.Workers < 1 || batch.Workers > 16 {
		return result, errors.New("walletprovider: RevokeWherePage needs a matcher, limit of 1–1000 and worker count of 1–16")
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	ctx, finish := p.lists.batchInvalidations(ctx)
	defer finish()
	page, err := p.listInstancePage(ctx, batch.After, batch.Limit)
	if err != nil {
		return result, fmt.Errorf("walletprovider: listing instances: %w", err)
	}
	jobs := make(chan int, len(page))
	for i, in := range page {
		if match(in) {
			jobs <- i
		}
		if err := ctx.Err(); err != nil {
			return result, err
		}
	}
	close(jobs)
	now := p.now()
	type outcome struct {
		revoked bool
		err     error
	}
	outcomes := make([]outcome, len(page))
	var wg sync.WaitGroup
	for range min(batch.Workers, len(jobs)) {
		wg.Go(func() {
			for i := range jobs {
				outcomes[i].revoked, outcomes[i].err = p.revokeMatched(ctx, page[i], now, reason)
			}
		})
	}
	wg.Wait()
	for i, outcome := range outcomes {
		if outcome.revoked {
			result.Revoked++
		}
		if err != nil {
			continue
		}
		if outcome.err != nil {
			err = fmt.Errorf("walletprovider: revoking instance %q: %w", page[i].ID, outcome.err)
		} else {
			result.After = page[i].ID
		}
	}
	result.Done = err == nil && len(page) < batch.Limit
	return result, err
}

// revokeMatched counts each unfinished match once. A failed write may have
// committed. Re-read before retrying and keep the original revocation reason.
func (p *Provider) revokeMatched(ctx context.Context, in Instance, now time.Time, reason string) (out bool, outcomeErr error) {
	defer func() {
		if out || outcomeErr != nil {
			p.deps.Audit.Emit(ctx, "provider.revoke_matched", in.ID, p.now(), 0, outcomeErr == nil)
		}
	}()
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if in.State == StateRevoked && p.statusesFinished(ctx, in, now) {
		return false, nil
	}
	id := in.ID
	retry := false
	return retryCleanupStore(ctx, func() (bool, error) {
		if retry {
			fresh, err := p.getInstance(ctx, id)
			if err != nil {
				return false, err
			}
			in = fresh
		}
		retry = true
		var err error
		if in.State == StateRevoked {
			err = p.settleUsing(ctx, id, StateRevoked, p.repairStatus)
		} else {
			err = p.Revoke(ctx, id, reason)
		}
		return err == nil, err
	}, ErrInstanceNotFound, ErrNotFound, statuslist.ErrIndexNotReserved, ErrConflict)
}

func (p *Provider) repairStatus(ctx context.Context, ref statuslist.StatusListRef, status statuslist.StatusType, now time.Time) error {
	if matches, err := p.keyStatusMatches(ctx, ref, status, now); err != nil || matches {
		return err
	}
	return p.setStatus(ctx, ref, status, now)
}
