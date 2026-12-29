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
type clientDriver struct {
	redacted
	endpoint        *socketEndpoint
	round           *opening
	active          *clientOwner
	policy          addressPolicy
	approval, bound setupApproval
	mu              sync.Mutex
	role            byte
	dialed, closed  bool
}

type opening struct {
	redacted
	ctx      context.Context
	cancel   context.CancelFunc
	done     chan struct{}
	waiters  map[*waiter]struct{}
	owner    *clientOwner
	err      error
	approval setupApproval
	role     byte
}

type waiter struct{ done <-chan struct{} }

func driver(t testing.TB, e *socketEndpoint, s *setupService, role byte) *clientDriver {
	t.Helper()
	a := require.New(t)
	a.Equal(s.local, e.route.remote)
	policy, err := (addressConfig{}).bind(e.route.remote, nil)
	a.NoError(err)
	d := &clientDriver{
		endpoint: e, role: role, policy: policy,
		approval: setupApproval{pin: testDeployment(t).Identity(), route: e.route},
	}
	t.Cleanup(d.shutdown)
	return d
}

// The first waiter reserves the flight before creating keys or
// sending Probe. Every listener waits independently. A dial socket
// belongs to one attempt even after its channel is lost.
func (d *clientDriver) connect(ctx context.Context) (*clientOwner, error) {
	d.mu.Lock()
	if err := ctx.Err(); err != nil {
		d.mu.Unlock()
		return nil, err
	}
	if d.closed || d.dialed {
		d.mu.Unlock()
		return nil, errClosed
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
		f = &opening{
			ctx: shared, cancel: cancel, done: make(chan struct{}),
			waiters:  make(map[*waiter]struct{}),
			approval: d.approval, role: d.role,
		}
		d.round, d.dialed = f, d.role == roleDial
	}
	if len(f.waiters) >= handleLimit || f.ctx.Err() != nil {
		d.mu.Unlock()
		return nil, errLimit
	}
	w := &waiter{done: ctx.Done()}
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
func (d *clientDriver) check(o *clientOwner) error {
	if d.closed || o == nil || o != d.active {
		return errClosed
	}
	e := d.endpoint
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed || o.route != e.route || d.approval != d.bound || o.role != d.role {
		o.close()
		return errTrust
	}
	o.c.mu.Lock()
	defer o.c.mu.Unlock()
	return o.check()
}

func (d *clientDriver) shutdown() {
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
func (d *clientDriver) eligible(f *opening) error {
	if d.closed || d.round != f || d.endpoint.closed ||
		f.approval.route != d.endpoint.route || f.approval != d.approval ||
		f.role != d.role || f.ctx.Err() != nil {
		return errTrust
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

func (d *clientDriver) adopt(f *opening, x *setupTimer) error {
	if err := d.eligible(f); err != nil {
		return err
	}
	if !x.ready {
		return errReady
	}
	until, err := x.deadline()
	if err != nil {
		return err
	}
	state := x.attempt.state
	if err := d.approval.check(state.route, state.peer); err != nil {
		return err
	}
	records, err := takeRecords(x.attempt)
	if err != nil {
		return err
	}
	c := records.ch
	o, err := c.own(d.role, c.binding.service, d.policy)
	if err == nil {
		err = d.eligible(f)
	}
	if err == nil && !time.Now().Before(until) {
		err = errExpired
	}
	if err != nil {
		records.close()
		return err
	}
	d.active, f.owner, d.bound = o, o, f.approval
	return nil
}

func (d *clientDriver) open(f *opening) {
	e := d.endpoint
	r := setupReservation{clock: clock.Real(), route: f.approval.route, limits: testLimits(), budget: setupBudget}
	var x *setupTimer
	var wire [][]byte
	err := f.ctx.Err()
	if err == nil {
		x, wire, err = startSetup(r, f.approval, 20)
	}
	if err == nil {
		err = driveSetup(f.ctx, e, x, wire)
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
func driveSetup(ctx context.Context, e *socketEndpoint, x *setupTimer, wire [][]byte) error {
	return driveFlight(ctx, e, x, wire, nil)
}

// The gated driver stops here with no outgoing packet at the proof
// boundary. It supplies a fresh permit check for every Confirm write.
func driveFlight(ctx context.Context, e *socketEndpoint, x *setupTimer, wire [][]byte, confirm func() error) error {
	return driveObservedFlight(ctx, e, x, wire, confirm, nil)
}

// Synthetic dispatch occurs right at the sealed handoff. The test
// passes the original handle's context and remaining cutoff.
func (d *clientDriver) send(ctx context.Context, until time.Time, p recordHandoff) error {
	d.mu.Lock()
	o := d.active
	err := d.check(o)
	d.mu.Unlock()
	if err != nil {
		return err
	}
	envelope, err := parse(p.wire)
	if err != nil || p.route != o.route || envelope.kind != kindRecord || envelope.id != o.c.id {
		return errSource
	}
	if err := d.endpoint.writeBroker(ctx, until, p.wire); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !until.IsZero() && !time.Now().Before(until) {
		return errExpired
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.check(o)
}

func (d *clientDriver) read(ctx context.Context) (channelEvent, error) {
	d.mu.Lock()
	o := d.active
	err := d.check(o)
	d.mu.Unlock()
	if err != nil {
		return channelEvent{}, err
	}
	for {
		packet, err := d.endpoint.readBroker(ctx)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				o.close()
			}
			return channelEvent{}, err
		}
		if packet.data[5] != kindRecord {
			continue
		}
		route := d.endpoint.route
		route.remote = packet.from
		d.mu.Lock()
		defer d.mu.Unlock()
		if err := d.check(o); err != nil {
			return channelEvent{}, err
		}
		return o.receive(route, packet.data)
	}
}
