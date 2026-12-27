package broker

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/clock"
)

// Test-only prior approval and adoption. No public endpoint can
// obtain authorization from this adapter or enroll an unknown pin.
type clientDriverV3 struct {
	v3Redacted
	endpoint        *v3Endpoint
	round           *openingV3
	active          *v3ClientOwner
	policy          v3AddressPolicy
	approval, bound v3Approval
	mu              sync.Mutex
	role            byte
	dialed, closed  bool
}

type openingV3 struct {
	v3Redacted
	ctx      context.Context
	cancel   context.CancelFunc
	done     chan struct{}
	waiters  map[*waiterV3]struct{}
	owner    *v3ClientOwner
	err      error
	approval v3Approval
	role     byte
}

type waiterV3 struct{ done <-chan struct{} }

func driverV3(t testing.TB, e *v3Endpoint, s *v3SetupService, role byte) *clientDriverV3 {
	t.Helper()
	a := require.New(t)
	a.Equal(s.local, e.route.remote)
	policy, err := (v3AddressConfig{}).bind(e.route.remote, nil)
	a.NoError(err)
	d := &clientDriverV3{
		endpoint: e, role: role, policy: policy,
		approval: v3Approval{pin: deploymentV3(t).Identity(), route: e.route},
	}
	t.Cleanup(d.shutdown)
	return d
}

// The first waiter reserves the flight before creating keys or
// sending Probe. Every listener waits independently. A dial socket
// belongs to one attempt even after its channel is lost.
func (d *clientDriverV3) connect(ctx context.Context) (*v3ClientOwner, error) {
	d.mu.Lock()
	if err := ctx.Err(); err != nil {
		d.mu.Unlock()
		return nil, err
	}
	if d.closed || d.dialed {
		d.mu.Unlock()
		return nil, errV3Closed
	}
	if o := d.active; o != nil {
		err := d.check(o)
		d.mu.Unlock()
		if err != nil {
			return nil, err
		}
		return o, nil
	}
	f := d.round
	leader := f == nil
	if leader {
		shared, cancel := context.WithCancel(context.Background())
		f = &openingV3{
			ctx: shared, cancel: cancel, done: make(chan struct{}),
			waiters:  make(map[*waiterV3]struct{}),
			approval: d.approval, role: d.role,
		}
		d.round, d.dialed = f, d.role == v3Dial
	}
	if len(f.waiters) >= v3HandleLimit || f.ctx.Err() != nil {
		d.mu.Unlock()
		return nil, errV3Limit
	}
	w := &waiterV3{done: ctx.Done()}
	f.waiters[w] = struct{}{}
	if leader {
		go d.open(f)
	}
	d.mu.Unlock()

	select {
	case <-ctx.Done():
	case <-f.done:
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(f.waiters, w)
	if len(f.waiters) == 0 {
		f.cancel()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if f.err != nil {
		return nil, f.err
	}
	if err := d.check(f.owner); err != nil {
		return nil, err
	}
	return f.owner, nil
}

// Called with the driver lock held. A lost local approval or endpoint
// retires even a previously successful connection.
func (d *clientDriverV3) check(o *v3ClientOwner) error {
	if d.closed || o == nil || o != d.active {
		return errV3Closed
	}
	e := d.endpoint
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed || o.route != e.route || d.approval != d.bound || o.role != d.role {
		o.close()
		return errV3Trust
	}
	o.c.mu.Lock()
	defer o.c.mu.Unlock()
	return o.check()
}

func (d *clientDriverV3) shutdown() {
	d.mu.Lock()
	d.closed = true
	f, owner := d.round, d.active
	d.active = nil
	if f != nil {
		f.cancel()
	}
	d.mu.Unlock()
	if f != nil {
		<-f.done
	}
	if owner != nil {
		owner.close()
	}
}

// Hold the local decision and endpoint locks across final adoption,
// including the recheck after key transfer. Neither lock spans I/O.
func (d *clientDriverV3) eligible(f *openingV3) error {
	if d.closed || d.round != f || d.endpoint.closed ||
		f.approval.route != d.endpoint.route || f.approval != d.approval ||
		f.role != d.role || f.ctx.Err() != nil {
		return errV3Trust
	}
	for w := range f.waiters {
		select {
		case <-w.done:
		default:
			return nil
		}
	}
	return context.Canceled
}

func (d *clientDriverV3) adopt(f *openingV3, x *v3SetupTimer) error {
	if err := d.eligible(f); err != nil {
		return err
	}
	if !x.ready {
		return errV3Ready
	}
	until, err := x.deadline()
	if err != nil {
		return err
	}
	state := x.attempt.state
	if err := d.approval.check(state.route, state.peer); err != nil {
		return err
	}
	records, err := takeRecordsV3(x.attempt)
	if err != nil {
		return err
	}
	c := records.ch
	o, err := c.own(d.role, c.binding.service, d.policy)
	if err == nil {
		err = d.eligible(f)
	}
	if err == nil && !time.Now().Before(until) {
		err = errV3Expired
	}
	if err != nil {
		records.close()
		return err
	}
	d.active, f.owner, d.bound = o, o, f.approval
	return nil
}

func (d *clientDriverV3) open(f *openingV3) {
	e := d.endpoint
	r := v3Reservation{clock: clock.Real(), route: f.approval.route, limits: capsV3(), budget: v3SetupBudget}
	var x *v3SetupTimer
	var wire [][]byte
	err := f.ctx.Err()
	if err == nil {
		x, wire, err = startSetupV3(r, f.approval, 20)
	}
	if err == nil {
		err = driveSetupV3(f.ctx, e, x, wire)
	}
	d.mu.Lock()
	e.mu.Lock()
	if err == nil {
		err = d.adopt(f, x)
	}
	if x != nil {
		x.attempt.close()
	}
	f.err = err
	if d.round == f {
		d.round = nil
	}
	f.cancel()
	close(f.done)
	e.mu.Unlock()
	d.mu.Unlock()
}

// One driver serializes writes, reads and retries. A write failure
// ends this attempt. An already transmitted datagram cannot be recalled.
func driveSetupV3(ctx context.Context, e *v3Endpoint, x *v3SetupTimer, wire [][]byte) error {
	return driveFlightV3(ctx, e, x, wire, nil)
}

// The gated driver stops here with no outgoing packet at the proof
// boundary. It supplies a fresh permit check for every Confirm write.
func driveFlightV3(ctx context.Context, e *v3Endpoint, x *v3SetupTimer, wire [][]byte, confirm func() error) error {
	return driveObservedFlightV3(ctx, e, x, wire, confirm, nil)
}

func driveObservedFlightV3(
	ctx context.Context, e *v3Endpoint, x *v3SetupTimer, wire [][]byte,
	confirm func() error, observe func(time.Time, error) error,
) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if len(wire) != 0 {
			until, err := x.deadline()
			if err != nil {
				return err
			}
			for _, raw := range wire {
				if x.gated && len(raw) >= v3Header && raw[5] == v3Confirm {
					if confirm == nil {
						return errV3Trust
					}
					if err = confirm(); err != nil {
						return err
					}
				}
				if err = e.writeBroker(ctx, until, raw); err != nil {
					return err
				}
				if err = ctx.Err(); err != nil {
					return err
				}
			}
			if err = x.written(); err != nil {
				return err
			}
		}
		var next time.Time
		var err error
		wire, next, err = x.poll()
		if err != nil {
			return err
		}
		if len(wire) != 0 {
			continue
		}
		wait, cancel := context.WithDeadline(ctx, next)
		packet, err := e.readBroker(wait)
		if observe != nil && err != nil {
			err = observe(next, err)
		}
		cancel()
		if errors.Is(err, context.DeadlineExceeded) {
			continue
		}
		if err != nil {
			return err
		}
		route := e.route
		route.remote = packet.from
		result, ready, err := x.accept(route, packet.data)
		if err != nil || ready || x.paused {
			return err
		}
		wire = result.wire
	}
}

// Synthetic dispatch occurs right at the sealed handoff. The test
// passes the original handle's context and remaining cutoff.
func (d *clientDriverV3) send(ctx context.Context, until time.Time, p v3Handoff) error {
	d.mu.Lock()
	o := d.active
	err := d.check(o)
	d.mu.Unlock()
	if err != nil {
		return err
	}
	envelope, err := parseV3(p.wire)
	if err != nil || p.route != o.route || envelope.kind != v3Record || envelope.id != o.c.id {
		return errV3Source
	}
	if err := d.endpoint.writeBroker(ctx, until, p.wire); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !until.IsZero() && !time.Now().Before(until) {
		return errV3Expired
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.check(o)
}

func (d *clientDriverV3) read(ctx context.Context) (v3Event, error) {
	d.mu.Lock()
	o := d.active
	err := d.check(o)
	d.mu.Unlock()
	if err != nil {
		return v3Event{}, err
	}
	for {
		packet, err := d.endpoint.readBroker(ctx)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				o.close()
			}
			return v3Event{}, err
		}
		if packet.data[5] != v3Record {
			continue
		}
		route := d.endpoint.route
		route.remote = packet.from
		d.mu.Lock()
		defer d.mu.Unlock()
		if err := d.check(o); err != nil {
			return v3Event{}, err
		}
		return o.receive(route, packet.data)
	}
}
