package broker

import (
	"fmt"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/invitation"
)

// Synthetic local issuance and import. The original clock precedes
// the first send. Only the invitation package parses an actual link.
func linkFor(t testing.TB, reg operation) invitation.Window {
	t.Helper()
	if reg.use == useReusable {
		return invitation.Window{}
	}
	a := require.New(t)
	at := time.Unix(int64(reg.created), 0).UTC()
	w, err := invitation.StartWindow(at, reg.created, reg.expiry)
	a.NoError(err)
	if reg.role == roleDial {
		a.NoError(w.Bind(at, reg.instance.value, reg.expiry))
	}
	return w
}

func timing(t testing.TB, c *channelState, start time.Time, reg operation, discovery time.Time) *registration {
	t.Helper()
	w := linkFor(t, reg)
	c.mu.Lock()
	defer c.mu.Unlock()
	r, err := c.registration(start, reg, addrPolicy(t, false), w, discovery)
	require.New(t).NoError(err)
	return r
}

func TestRegistrationDelivery(t *testing.T) {
	now, client, _ := pairRecords(t, testLimits())
	c, start := client.ch, now.Now()
	ops := examples()
	for _, use := range []byte{useOnce, useReusable} {
		for _, role := range []byte{roleListen, roleDial} {
			reg, ack, match := ops[2].op, ops[3].op, ops[7].op
			if use == useOnce {
				reg, ack, match = ops[role-1].op, ops[4].op, ops[8].op
			}
			reg.role, match.role, ack.lease = role, role, 20
			for _, confirmed := range []bool{false, true} {
				end := 30 * time.Second
				if confirmed && role == roleListen {
					end = 50 * time.Second
				}
				for _, delay := range []time.Duration{21 * time.Second, end - 1, end, end + 1} {
					name := fmt.Sprintf("use%d/role%d/confirmed%t/%s", use, role, confirmed, delay)
					t.Run(name, func(t *testing.T) {
						a := require.New(t)
						r := timing(t, c, start, reg, time.Time{})
						if confirmed {
							a.NoError(r.registered(start, c.id, ack, 0))
							if role == roleListen || use == useReusable {
								a.NoError(r.refresh(start.Add(10*time.Second), ops[5].op))
								// Lose the renewal response.
							} else {
								a.Zero(r.renew)
								a.ErrorIs(r.refresh(start.Add(10*time.Second), ops[5].op), errLease)
							}
						}
						a.Equal(start.Add(end), r.wait)
						at := start.Add(delay)
						got, err := r.matched(at, c.id, match)
						if delay < end {
							a.NoError(err)
							a.Equal(matchDelivery{accepted: at}, got)
							a.Equal(match.ref, r.assoc.ref)
							a.Equal(match.match, r.assoc.match)
							a.Equal(match.peer, r.assoc.peer)
							a.True(r.assoc.accepts(c.id, ops[9].op))
						} else {
							a.ErrorIs(err, errExpired)
							a.Zero(got)
							a.Zero(r.assoc.match)
						}
						a.Zero(r.lease)
						a.Zero(r.renew)
						a.Zero(r.wait)
						again, err := r.matched(at.Add(1), c.id, match)
						a.ErrorIs(err, errClosed)
						a.Zero(again)
						a.ErrorIs(r.registered(at.Add(2), c.id, ack, 0), errClosed)
					})
				}
			}
		}
	}
}

func TestRegistrationOrigin(t *testing.T) {
	a := require.New(t)
	now, client, _ := pairRecords(t, testLimits())
	c, start := client.ch, now.Now()
	ops := examples()
	reg, ack, refresh := ops[2].op, ops[3].op, ops[5].op
	r := timing(t, c, start, reg, time.Time{})
	at := func(s int) time.Time { return start.Add(time.Duration(s) * time.Second) }
	ack.lease = 20
	retry, err := r.retry(at(9))
	a.NoError(err)
	a.Equal(reg, retry)
	a.NoError(r.registered(at(12), c.id, ack, 0))
	a.Equal(at(10), r.renew)
	a.Equal(at(20), r.lease)
	a.Equal(at(50), r.wait)
	a.ErrorIs(r.registered(at(12), c.id, ack, 10), errLease)
	a.Equal(at(10), r.renew)
	_, err = r.retry(at(12))
	a.ErrorIs(err, errLease)
	a.NoError(r.refresh(at(12), refresh))
	a.ErrorIs(r.refresh(at(13), refresh), errLease)
	retry, err = r.retry(at(14))
	a.NoError(err)
	a.Equal(refresh, retry)
	a.ErrorIs(r.registered(at(15), c.id, ack, 0), errAssociation)
	ack.opTuple = refresh.opTuple
	a.NoError(r.registered(at(16), c.id, ack, 0))
	a.Equal(at(22), r.renew)
	a.Equal(at(32), r.lease)
	a.Equal(at(62), r.wait)
	a.ErrorIs(r.refresh(at(22).Add(-1), refresh), errLease)
	a.ErrorIs(r.refresh(at(22), refresh), errAssociation)
	refresh.number++
	refresh.operation++
	a.NoError(r.refresh(at(22), refresh))
	a.NoError(r.check(at(32)))
	a.Zero(r.lease)
	a.Zero(r.renew)
	a.Equal(at(62), r.wait)
	_, err = r.retry(at(32))
	a.ErrorIs(err, errLease)
	a.ErrorIs(r.refresh(at(32), refresh), errLease)
	a.ErrorIs(r.check(at(62)), errExpired)
	a.ErrorIs(r.check(at(20)), errClosed)

	// A long first lease allows even a delayed short renewal to
	// become immediately due, without changing the renewal origin.
	r = timing(t, c, start, reg, time.Time{})
	ack = ops[3].op
	a.NoError(r.registered(start, c.id, ack, 0))
	a.NoError(r.refresh(at(30), ops[5].op))
	ack.opTuple, ack.lease = ops[5].op.opTuple, 20
	a.NoError(r.registered(at(42), c.id, ack, 0))
	a.Equal(at(40), r.renew)
	a.Equal(at(50), r.lease)
	a.Equal(at(80), r.wait)
	a.NoError(r.refresh(at(42), refresh))
}

func TestRegistrationSendCutoffs(t *testing.T) {
	a := require.New(t)
	now, client, _ := pairRecords(t, testLimits())
	c, start := client.ch, now.Now()
	ops := examples()
	reg, ack, refresh := ops[2].op, ops[3].op, ops[5].op
	r := timing(t, c, start, reg, time.Time{})
	retry, err := r.retry(start.Add(matchWait))
	a.ErrorIs(err, errExpired)
	a.Zero(retry)
	discovery := start.Add(35 * time.Second)
	r = timing(t, c, start, reg, discovery)
	a.NoError(r.registered(start, c.id, ack, 0))
	bad := refresh
	bad.operation = 0
	a.ErrorIs(r.refresh(r.renew, bad), errOperation)
	bad = refresh
	bad.ref.value[0]++
	a.ErrorIs(r.refresh(r.renew, bad), errAssociation)
	a.Equal(reg, r.assoc.current)
	a.Zero(r.sent)
	a.ErrorIs(r.refresh(discovery, refresh), errExpired)
	a.Zero(r.wait)
	a.Zero(r.lease)
	a.Zero(r.renew)
	// Losing clock validity on a registration also closes its
	// original invitation window for aliases outside the broker.
	r = timing(t, c, start, ops[0].op, time.Time{})
	link := r.link
	a.ErrorIs(r.check(start.Add(-1)), invitation.ErrClock)
	_, err = link.Until(start.Add(1))
	a.ErrorIs(err, invitation.ErrClock)
}

func TestRegistrationLateReplies(t *testing.T) {
	now, client, _ := pairRecords(t, testLimits())
	c, start := client.ch, now.Now()
	ops := examples()
	for _, tc := range []struct {
		name           string
		initial, reply uint32
		at, wait       int
	}{
		{"first lease", 0, 20, 20, 30},
		{"first wait", 0, 60, 30, 30},
		{"prior lease", 20, 60, 20, 50},
		{"refresh lease", 60, 20, 50, 90},
	} {
		for _, delta := range []time.Duration{-1, 0, 1} {
			t.Run(fmt.Sprintf("%s/%s", tc.name, delta), func(t *testing.T) {
				a := require.New(t)
				r := timing(t, c, start, ops[2].op, time.Time{})
				ack := ops[3].op
				origin := start
				if tc.initial != 0 {
					ack.lease = tc.initial
					a.NoError(r.registered(start, c.id, ack, 0))
					origin = r.renew
					a.NoError(r.refresh(origin, ops[5].op))
					ack.opTuple = ops[5].op.opTuple
				}
				at := start.Add(time.Duration(tc.at)*time.Second + delta)
				ack.lease = tc.reply
				err := r.registered(at, c.id, ack, 0)
				if delta < 0 {
					a.NoError(err)
					a.Equal(origin.Add(time.Duration(tc.reply)*time.Second), r.lease)
					return
				}
				if tc.at == tc.wait {
					a.ErrorIs(err, errExpired)
					a.Zero(r.wait)
					return
				}
				a.ErrorIs(err, errLease)
				ack.lease = 600
				a.ErrorIs(r.registered(at.Add(1), c.id, ack, 0), errLease)
				a.Zero(r.renew)
				a.Equal(start.Add(time.Duration(tc.wait)*time.Second), r.wait)
				_, err = r.matched(at.Add(2), c.id, ops[7].op)
				a.NoError(err)
			})
		}
	}
}

func TestRegistrationRenewal(t *testing.T) {
	a := require.New(t)
	now, client, _ := pairRecords(t, testLimits())
	c, start := client.ch, now.Now()
	ops := examples()
	reg, ack := ops[2].op, ops[3].op
	for _, tc := range []struct {
		role            byte
		seconds         uint32
		first, earliest time.Duration
	}{
		{roleListen, 1, 500 * time.Millisecond, 450 * time.Millisecond},
		{roleListen, 21, 10500 * time.Millisecond, 9450 * time.Millisecond},
		{roleListen, 3600, 30 * time.Second, 27 * time.Second},
		{roleDial, 20, 5 * time.Second, 4500 * time.Millisecond},
	} {
		reg.role, ack.lease = tc.role, tc.seconds
		for _, j := range []uint8{0, 1, 5, 10, 255} {
			r := timing(t, c, start, reg, time.Time{})
			a.NoError(r.registered(start, c.id, ack, j))
			d := r.renew.Sub(start)
			a.GreaterOrEqual(d, tc.earliest)
			a.LessOrEqual(d, tc.first)
			if j == 0 {
				a.Equal(tc.first, d)
			} else if j >= 10 {
				a.Equal(tc.earliest, d)
			}
		}
	}
	reg.role, ack.lease = roleDial, 20
	r := timing(t, c, start, reg, time.Time{})
	a.NoError(r.registered(start, c.id, ack, 0))
	a.NoError(r.refresh(r.renew, ops[5].op))
	ack.opTuple, ack.lease = ops[5].op.opTuple, 60
	a.NoError(r.registered(start.Add(6*time.Second), c.id, ack, 0))
	a.Equal(start.Add(30*time.Second), r.wait)
	a.Equal(r.wait, r.lease)
	a.Equal(start.Add(10*time.Second), r.renew)
}

func TestRegistrationEarlierCutoffs(t *testing.T) {
	limits := testLimits()
	limits.age = 20
	now, client, _ := pairRecords(t, limits)
	c, start := client.ch, now.Now().Add(6*time.Second)
	ops := examples()
	for _, bound := range []string{"age", "discovery", "invitation", "shortened"} {
		for _, role := range []byte{roleListen, roleDial} {
			if role == roleDial && bound == "shortened" {
				continue // A dial cannot negotiate a shorter lifetime.
			}
			for _, delta := range []time.Duration{-1, 0, 1} {
				t.Run(fmt.Sprintf("%s/role%d/%s", bound, role, delta), func(t *testing.T) {
					a := require.New(t)
					reg, ack, match := ops[2].op, ops[3].op, ops[7].op
					end := start.Add(14 * time.Second)
					var discovery time.Time
					switch bound {
					case "discovery":
						end = start.Add(10 * time.Second)
						discovery = end
					case "invitation", "shortened":
						end = start.Add(8 * time.Second)
						discovery = start.Add(11 * time.Second)
						reg, ack, match = ops[role-1].op, ops[4].op, ops[8].op
						ack.expiry = uint64(end.Unix())
						match.expiry = ack.expiry
						if bound == "invitation" {
							reg.expiry = ack.expiry
						}
					}
					reg.role, match.role = role, role
					r := timing(t, c, start, reg, discovery)
					a.NoError(r.registered(start, c.id, ack, 0))
					a.Equal(end, r.wait)
					a.Equal(end, r.lease)
					at := end.Add(delta)
					got, err := r.matched(at, c.id, match)
					if delta < 0 {
						a.NoError(err)
						a.Equal(matchDelivery{accepted: at, discovery: discovery}, got)
					} else {
						a.Error(err)
						a.Zero(got)
					}
					a.Zero(r.wait)
					// Original cutoffs also apply when Matched arrives first.
					r = timing(t, c, start, reg, discovery)
					got, err = r.matched(at, c.id, match)
					if delta < 0 {
						a.NoError(err)
						a.Equal(matchDelivery{accepted: at, discovery: discovery}, got)
					} else {
						a.Error(err)
						a.Zero(got)
					}
				})
			}
		}
	}
}

func TestRegistrationInvitation(t *testing.T) {
	a := require.New(t)
	limits := testLimits()
	limits.age = 90
	now, client, _ := pairRecords(t, limits)
	c, start := client.ch, now.Now()
	p := addrPolicy(t, false)
	ops := examples()
	issuer, dial, ack, match := ops[0].op, ops[1].op, ops[4].op, ops[8].op
	for _, tc := range []struct {
		reg  operation
		link invitation.Window
	}{
		{issuer, invitation.Window{}},
		{issuer, linkFor(t, dial)},
		{dial, linkFor(t, issuer)},
		{dial, invitation.Window{}},
		{ops[2].op, linkFor(t, issuer)},
	} {
		c.mu.Lock()
		r, err := c.registration(start, tc.reg, p, tc.link, time.Time{})
		c.mu.Unlock()
		a.ErrorIs(err, errAssociation)
		a.Nil(r)
	}
	// An issuer cannot advertise time beyond first Confirm + age.
	r := timing(t, c, start, issuer, time.Time{})
	a.ErrorIs(r.registered(start, c.id, ack, 0), invitation.ErrAcceptance)
	a.Zero(r.assoc.ref)
	a.Zero(r.wait)
	ack.expiry = uint64(start.Unix() + 90)
	r = timing(t, c, start, issuer, time.Time{})
	a.NoError(r.registered(start, c.id, ack, 0))
	a.Equal(ack.expiry, r.assoc.expiry)
	a.NoError(r.refresh(r.renew, ops[5].op))
	ack.opTuple = ops[5].op.opTuple
	ack.expiry--
	a.ErrorIs(r.registered(r.sent, c.id, ack, 0), errAssociation)
	ack.expiry++
	a.NoError(r.registered(r.sent, c.id, ack, 0))
	a.Equal(start.Add(90*time.Second), r.wait)
	// An imported invitation can outlive the local channel. Require
	// exact expiry and instance even when Matched is the first reply.
	r = timing(t, c, start, dial, time.Time{})
	match.role = roleDial
	match.expiry--
	got, err := r.matched(start, c.id, match)
	a.ErrorIs(err, errAssociation)
	a.Zero(got)
	match.expiry++
	match.instance.value[1]++
	_, err = r.matched(start, c.id, match)
	a.ErrorIs(err, errAssociation)
	match.instance = dial.instance
	_, err = r.matched(start, c.id, match)
	a.NoError(err)
}

func TestRegistrationIsolation(t *testing.T) {
	a := require.New(t)
	now, client, _ := pairRecords(t, testLimits())
	c, start := client.ch, now.Now()
	ops := examples()
	reg, ack, match := ops[2].op, ops[3].op, ops[7].op
	first := timing(t, c, start, reg, time.Time{})
	reg.create++
	reg.operation++
	reg.rid.value[1]++
	second := timing(t, c, start, reg, time.Time{})
	a.ErrorIs(second.registered(start, c.id, ack, 0), errAssociation)
	a.ErrorIs(first.registered(start, wireID{}, ack, 0), errAssociation)
	a.NoError(first.registered(start, c.id, ack, 0))
	a.NoError(first.check(start.Add(time.Second)))
	a.ErrorIs(first.check(start), errClock)
	a.ErrorIs(first.check(start.Add(2*time.Second)), errClosed)
	a.Zero(first.lease)
	a.Zero(first.wait)
	match.opTuple = reg.opTuple
	_, err := second.matched(start.Add(time.Second), c.id, match)
	a.NoError(err)
	a.Equal("[redacted]", fmt.Sprintf("%#v", *second))
	third := timing(t, c, start, ops[2].op, time.Time{})
	third.stop()
	a.ErrorIs(third.registered(start, c.id, ack, 0), errClosed)
	_, err = third.matched(start, c.id, ops[7].op)
	a.ErrorIs(err, errClosed)
}

// Test-only owner. Hold one lock across opening, current eligibility,
// the final time sample and delivery. No socket or trust integration.
type timingOwner struct {
	mu      sync.Mutex
	client  recordState
	reg     *registration
	blocked bool
}

func (o *timingOwner) receive(wire []byte, afterOpen func()) (matchDelivery, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	c := o.client.ch
	body, err := o.client.openReply(c.route, wire, &o.reg.assoc)
	if err != nil {
		return matchDelivery{}, err
	}
	if afterOpen != nil {
		afterOpen()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	at := c.clock.Now()
	if o.blocked || c.keys == nil || !c.limits.live(c.start, c.active, at) {
		o.reg.stop()
		return matchDelivery{}, errClosed
	}
	if body.kind == opRegistered {
		return matchDelivery{}, o.reg.registered(at, c.id, body, 0)
	}
	return o.reg.matched(at, c.id, body)
}

func TestRegistrationProtectedDelivery(t *testing.T) {
	a := require.New(t)
	now, client, server := pairRecords(t, testLimits())
	start := now.Now()
	ops := examples()
	reg, ack, match := ops[2].op, ops[3].op, ops[7].op
	r := timing(t, client.ch, start, reg, time.Time{})
	owner := timingOwner{client: client, reg: r}
	ack.lease = 20
	wire := matchRecord(t, server, ack)
	bad := append([]byte(nil), wire...)
	bad[len(bad)-1] ^= 1
	_, err := owner.receive(bad, nil)
	a.ErrorIs(err, errTag)
	a.Zero(r.lease)
	_, err = owner.receive(wire, nil)
	a.NoError(err)
	now.move(10 * time.Second)
	a.NoError(r.refresh(now.Now(), ops[5].op))
	now.move(9 * time.Second)
	// Commit at 19. A different registration cannot use this wait.
	wrong := match
	wrong.create++
	_, err = owner.receive(matchRecord(t, server, wrong), nil)
	a.ErrorIs(err, errAssociation)
	wire = matchRecord(t, server, match)
	retry := matchRecord(t, server, match)
	now.move(2 * time.Second)
	// Two fresh records race after the lease lapsed. Only one can
	// start the path, even if delivered in reverse record order.
	type result struct {
		got matchDelivery
		err error
	}
	out := make(chan result, 2)
	for _, raw := range [][]byte{wire, retry} {
		go func() {
			got, err := owner.receive(raw, nil)
			out <- result{got, err}
		}()
	}
	accepted := 0
	for range 2 {
		res := <-out
		if res.err == nil {
			accepted++
			a.Equal(matchDelivery{accepted: start.Add(21 * time.Second)}, res.got)
		} else {
			a.ErrorIs(res.err, errClosed)
			a.Zero(res.got)
		}
	}
	a.Equal(1, accepted)
	a.Equal(match.match, r.assoc.match)
	_, err = owner.receive(wire, nil)
	a.ErrorIs(err, errReplay)
	_, err = owner.receive(matchRecord(t, server, ack), nil)
	a.ErrorIs(err, errAssociation)
}

func TestRegistrationFinalCheck(t *testing.T) {
	for _, event := range []string{"cancel", "supersede", "retire", "final record", "policy", "deadline", "idle"} {
		t.Run(event, func(t *testing.T) {
			a := require.New(t)
			limits := testLimits()
			if event == "final record" {
				limits.records = 1
			}
			if event == "idle" {
				limits.idle = 2
			}
			now, client, server := pairRecords(t, limits)
			ops := examples()
			reg, match := ops[2].op, ops[7].op
			r := timing(t, client.ch, now.Now(), reg, time.Time{})
			owner := timingOwner{client: client, reg: r}
			wire := matchRecord(t, server, match)
			cause := errClosed
			got, err := owner.receive(wire, func() {
				switch event {
				case "cancel":
					r.stop()
				case "supersede":
					owner.blocked = true
				case "retire":
					client.close()
				case "policy":
					r.assoc.addresses = addressPolicy{}
					cause = errDestination
				case "deadline":
					now.move(matchWait)
					cause = errExpired
				case "idle":
					now.move(2 * time.Second)
				}
			})
			a.ErrorIs(err, cause)
			a.Zero(got)
			a.Zero(r.assoc.match)
			if event != "policy" {
				a.Zero(r.wait)
			}
		})
	}
}

func TestRegistrationInvalidStart(t *testing.T) {
	a := require.New(t)
	now, client, server := pairRecords(t, testLimits())
	start := now.Now()
	ops := examples()
	reg := ops[2].op
	p := addrPolicy(t, false)
	begin := func(c *channelState, op operation, discovery time.Time, want error) {
		t.Helper()
		c.mu.Lock()
		defer c.mu.Unlock()
		r, err := c.registration(start, op, p, invitation.Window{}, discovery)
		a.ErrorIs(err, want)
		a.Nil(r)
	}
	begin(server.ch, reg, time.Time{}, errClosed)
	begin(client.ch, reg, start, errExpired)
	begin(client.ch, ops[5].op, time.Time{}, errOperation)
	invalid := reg
	invalid.operation = 0
	begin(client.ch, invalid, time.Time{}, errOperation)
	p.broker = netip.AddrPort{}
	begin(client.ch, reg, time.Time{}, errSource)
	client.close()
	begin(client.ch, reg, time.Time{}, errClosed)
}

func BenchmarkRegistrationTiming(b *testing.B) {
	now, client, _ := pairRecords(b, testLimits())
	start, at := now.Now(), now.Now().Add(21*time.Second)
	ops := examples()
	ack, match := ops[3].op, ops[7].op
	ack.lease = 20
	template := timing(b, client.ch, start, ops[2].op, time.Time{})
	b.ReportAllocs()
	for b.Loop() {
		r := *template
		if err := r.registered(start, client.ch.id, ack, 0); err != nil {
			b.Fatal(err)
		}
		if _, err := r.matched(at, client.ch.id, match); err != nil {
			b.Fatal(err)
		}
	}
}
