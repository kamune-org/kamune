//go:build kamune_v3_integration

package broker

import (
	"context"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// One report per requested control, in caller order. A published
// listener keeps its own caller and results even if a sibling fails
// or the batch is canceled. No service callback restores listeners.
type pinRestored struct {
	redacted
	listener *pinStanding
	err      error
}

func (r pinLoss) restore(
	ctx context.Context, selected ...*pinStanding,
) (*pinned, []pinRestored, error) {
	q := r.request
	if q == nil || !q.used.CompareAndSwap(false, true) {
		return nil, nil, errAssociation
	}
	defer q.resolve()
	if len(selected) == 0 || len(selected) > handleLimit {
		return nil, nil, errAssociation
	}
	select {
	case <-ctx.Done():
		return nil, nil, ctx.Err()
	case <-q.old.done:
	}
	if err := q.current(); err != nil {
		return nil, nil, err
	}
	reports := make([]pinRestored, len(selected))
	items := make([]pinRestoreItem, 0, len(selected))
	batch := restoreBatch(ctx)
	for idx, s := range selected {
		item, err := q.item(batch, s, idx)
		if err != nil {
			reports[idx].err = err
			continue
		}
		items = append(items, item)
	}
	if len(items) == 0 {
		return nil, reports, restoreErrors(reports)
	}
	setup, finish := watchRestores(ctx, items)
	defer finish()
	p, err := q.reopen(setup, items)
	if err != nil {
		for i := range items {
			it := &items[i]
			reports[it.index].err = errors.Join(err, it.check())
		}
		return nil, reports, restoreErrors(reports)
	}
	// Stagger from the same Ready, without charging the last listener
	// the sum of all preceding delays. First orders remain serialized.
	now := time.Now()
	for i := range items {
		items[i].at = now.Add(retryDelay(0, 20))
	}
	slices.SortFunc(items, func(a, b pinRestoreItem) int { return a.at.Compare(b.at) })
	keep := false
	for i := range items {
		it := &items[i]
		res := &reports[it.index]
		res.listener, res.err = it.start(p)
		if res.listener != nil {
			it.transfer.from.offer.transferred = true
			keep = true
		}
	}
	if !keep {
		p.close()
		return nil, reports, restoreErrors(reports)
	}
	return p, reports, nil
}

func restoreErrors(reports []pinRestored) error {
	causes := make([]error, len(reports))
	for i := range reports {
		causes[i] = reports[i].err
	}
	return errors.Join(causes...)
}

// Stop setup when the last original selection goes away. No subscriber
// extends a caller's deadline or cancels a different listener. Join all
// waiters before returning. The new grant owns its own lifetime.
func watchRestores(
	ctx context.Context, items []pinRestoreItem,
) (context.Context, func()) {
	setup, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	var remaining atomic.Int32
	remaining.Store(int32(len(items)))
	for i := range items {
		it := &items[i]
		// The caller sorts items after setup. Capture only immutable
		// signals here, independent of later slice positions.
		lost := make(chan struct{})
		it.lost = lost
		w, stopped := it.route.Watch(), it.transfer.from.stopped
		wg.Go(func() {
			defer close(lost)
			if w.WaitForDispatch(setup.Done(), stopped) &&
				remaining.Add(-1) == 0 {
				cancel()
			}
		})
	}
	return setup, func() { cancel(); wg.Wait() }
}

// Only a fresh automatic proof under the saved deployment snapshot.
// A failed claim or an intervening setup must also dispose the ticket.
func (q *pinLostChannel) reopen(
	ctx context.Context, items []pinRestoreItem,
) (*pinned, error) {
	ticket, err := q.restart.Begin(ctx, q.old.grant)
	if err != nil {
		return nil, err
	}
	defer ticket.Cancel()
	if !slices.ContainsFunc(items, func(i pinRestoreItem) bool { return i.check() == nil }) {
		return nil, context.Canceled
	}
	d := q.old.driver
	p, question, err := d.connectAfter(ctx, ticket, q.generation)
	if err != nil {
		question.Cancel()
		return nil, err
	}
	// Adoption copied the current local policy after the wire
	// exchange. Never restore across an intervening policy change.
	if err = q.checkPolicy(p.owner.policy); err != nil {
		p.close()
		return nil, err
	}
	if err = p.automate(); err != nil {
		p.close()
		return nil, err
	}
	return p, nil
}

func (i *pinRestoreItem) start(p *pinned) (*pinStanding, error) {
	timer := time.NewTimer(time.Until(i.at))
	defer timer.Stop()
	select {
	case <-i.transfer.canceled:
		return nil, i.transfer.check(time.Now())
	case <-p.owner.ended:
		return nil, errClosed
	case <-i.lost:
	case <-timer.C:
	}
	if err := i.check(); err != nil {
		return nil, err
	}
	o := p.owner
	o.c.mu.Lock()
	auth, err := p.authorityLocked()
	o.c.mu.Unlock()
	if err != nil {
		return nil, err
	}
	choice := i.prior.origin
	choice.route, err = i.route.Rebind(choice.caller, choice.local, auth.auth, p.channel, o.service)
	if err != nil {
		return nil, err
	}
	if err := i.check(); err != nil {
		return nil, err
	}
	return p.startChoice(choice, i.prior.window, &i.transfer)
}
