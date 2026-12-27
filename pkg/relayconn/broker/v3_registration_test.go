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
func linkForV3(t testing.TB, reg v3Operation) invitation.Window {
	t.Helper()
	if reg.use == v3Reuse {
		return invitation.Window{}
	}
	a := require.New(t)
	at := time.Unix(int64(reg.created), 0).UTC()
	w, err := invitation.StartWindow(at, reg.created, reg.expiry)
	a.NoError(err)
	if reg.role == v3Dial {
		a.NoError(w.Bind(at, reg.instance.value, reg.expiry))
	}
	return w
}

func timingV3(t testing.TB, c *v3Channel, start time.Time, reg v3Operation, discovery time.Time) *v3Registration {
	t.Helper()
	w := linkForV3(t, reg)
	c.mu.Lock()
	defer c.mu.Unlock()
	r, err := c.registration(start, reg, addrPolicyV3(t, false), w, discovery)
	require.New(t).NoError(err)
	return r
}

func TestV3RegistrationDelivery(t *testing.T) {
	now, client, _ := pairRecordsV3(t, capsV3())
	c, start := client.ch, now.Now()
	ops := examplesV3()
	for _, use := range []byte{v3Once, v3Reuse} {
		for _, role := range []byte{v3Listen, v3Dial} {
			reg, ack, match := ops[2].op, ops[3].op, ops[7].op
			if use == v3Once {
				reg, ack, match = ops[role-1].op, ops[4].op, ops[8].op
			}
			reg.role, match.role, ack.lease = role, role, 20
			for _, confirmed := range []bool{false, true} {
				end := 30 * time.Second
				if confirmed && role == v3Listen {
					end = 50 * time.Second
				}
				for _, delay := range []time.Duration{21 * time.Second, end - 1, end, end + 1} {
					name := fmt.Sprintf("use%d/role%d/confirmed%t/%s", use, role, confirmed, delay)
					t.Run(name, func(t *testing.T) {
						a := require.New(t)
						r := timingV3(t, c, start, reg, time.Time{})
						if confirmed {
							a.NoError(r.registered(start, c.id, ack, 0))
							if role == v3Listen || use == v3Reuse {
								a.NoError(r.refresh(start.Add(10*time.Second), ops[5].op))
								// Lose the renewal response.
							} else {
								a.Zero(r.renew)
								a.ErrorIs(r.refresh(start.Add(10*time.Second), ops[5].op), errV3Lease)
							}
						}
						a.Equal(start.Add(end), r.wait)
						at := start.Add(delay)
						got, err := r.matched(at, c.id, match)
						if delay < end {
							a.NoError(err)
							a.Equal(v3Delivery{accepted: at}, got)
							a.Equal(match.ref, r.assoc.ref)
							a.Equal(match.match, r.assoc.match)
							a.Equal(match.peer, r.assoc.peer)
							a.True(r.assoc.accepts(c.id, ops[9].op))
						} else {
							a.ErrorIs(err, errV3Expired)
							a.Zero(got)
							a.Zero(r.assoc.match)
						}
						a.Zero(r.lease)
						a.Zero(r.renew)
						a.Zero(r.wait)
						again, err := r.matched(at.Add(1), c.id, match)
						a.ErrorIs(err, errV3Closed)
						a.Zero(again)
						a.ErrorIs(r.registered(at.Add(2), c.id, ack, 0), errV3Closed)
					})
				}
			}
		}
	}
}

func TestV3RegistrationOrigin(t *testing.T) {
	a := require.New(t)
	now, client, _ := pairRecordsV3(t, capsV3())
	c, start := client.ch, now.Now()
	ops := examplesV3()
	reg, ack, refresh := ops[2].op, ops[3].op, ops[5].op
	r := timingV3(t, c, start, reg, time.Time{})
	at := func(s int) time.Time { return start.Add(time.Duration(s) * time.Second) }
	ack.lease = 20
	retry, err := r.retry(at(9))
	a.NoError(err)
	a.Equal(reg, retry)
	a.NoError(r.registered(at(12), c.id, ack, 0))
	a.Equal(at(10), r.renew)
	a.Equal(at(20), r.lease)
	a.Equal(at(50), r.wait)
	a.ErrorIs(r.registered(at(12), c.id, ack, 10), errV3Lease)
	a.Equal(at(10), r.renew)
	_, err = r.retry(at(12))
	a.ErrorIs(err, errV3Lease)
	a.NoError(r.refresh(at(12), refresh))
	a.ErrorIs(r.refresh(at(13), refresh), errV3Lease)
	retry, err = r.retry(at(14))
	a.NoError(err)
	a.Equal(refresh, retry)
	a.ErrorIs(r.registered(at(15), c.id, ack, 0), errV3Association)
	ack.v3Tuple = refresh.v3Tuple
	a.NoError(r.registered(at(16), c.id, ack, 0))
	a.Equal(at(22), r.renew)
	a.Equal(at(32), r.lease)
	a.Equal(at(62), r.wait)
	a.ErrorIs(r.refresh(at(22).Add(-1), refresh), errV3Lease)
	a.ErrorIs(r.refresh(at(22), refresh), errV3Association)
	refresh.number++
	refresh.operation++
	a.NoError(r.refresh(at(22), refresh))
	a.NoError(r.check(at(32)))
	a.Zero(r.lease)
	a.Zero(r.renew)
	a.Equal(at(62), r.wait)
	_, err = r.retry(at(32))
	a.ErrorIs(err, errV3Lease)
	a.ErrorIs(r.refresh(at(32), refresh), errV3Lease)
	a.ErrorIs(r.check(at(62)), errV3Expired)
	a.ErrorIs(r.check(at(20)), errV3Closed)

	// A long first lease allows even a delayed short renewal to
	// become immediately due, without changing the renewal origin.
	r = timingV3(t, c, start, reg, time.Time{})
	ack = ops[3].op
	a.NoError(r.registered(start, c.id, ack, 0))
	a.NoError(r.refresh(at(30), ops[5].op))
	ack.v3Tuple, ack.lease = ops[5].op.v3Tuple, 20
	a.NoError(r.registered(at(42), c.id, ack, 0))
	a.Equal(at(40), r.renew)
	a.Equal(at(50), r.lease)
	a.Equal(at(80), r.wait)
	a.NoError(r.refresh(at(42), refresh))
}

func TestV3RegistrationSendCutoffs(t *testing.T) {
	a := require.New(t)
	now, client, _ := pairRecordsV3(t, capsV3())
	c, start := client.ch, now.Now()
	ops := examplesV3()
	reg, ack, refresh := ops[2].op, ops[3].op, ops[5].op
	r := timingV3(t, c, start, reg, time.Time{})
	retry, err := r.retry(start.Add(v3MatchWait))
	a.ErrorIs(err, errV3Expired)
	a.Zero(retry)
	discovery := start.Add(35 * time.Second)
	r = timingV3(t, c, start, reg, discovery)
	a.NoError(r.registered(start, c.id, ack, 0))
	bad := refresh
	bad.operation = 0
	a.ErrorIs(r.refresh(r.renew, bad), errV3Operation)
	bad = refresh
	bad.ref.value[0]++
	a.ErrorIs(r.refresh(r.renew, bad), errV3Association)
	a.Equal(reg, r.assoc.current)
	a.Zero(r.sent)
	a.ErrorIs(r.refresh(discovery, refresh), errV3Expired)
	a.Zero(r.wait)
	a.Zero(r.lease)
	a.Zero(r.renew)
	// Losing clock validity on a registration also closes its
	// original invitation window for aliases outside the broker.
	r = timingV3(t, c, start, ops[0].op, time.Time{})
	link := r.link
	a.ErrorIs(r.check(start.Add(-1)), invitation.ErrClock)
	_, err = link.Until(start.Add(1))
	a.ErrorIs(err, invitation.ErrClock)
}

func TestV3RegistrationLateReplies(t *testing.T) {
	now, client, _ := pairRecordsV3(t, capsV3())
	c, start := client.ch, now.Now()
	ops := examplesV3()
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
				r := timingV3(t, c, start, ops[2].op, time.Time{})
				ack := ops[3].op
				origin := start
				if tc.initial != 0 {
					ack.lease = tc.initial
					a.NoError(r.registered(start, c.id, ack, 0))
					origin = r.renew
					a.NoError(r.refresh(origin, ops[5].op))
					ack.v3Tuple = ops[5].op.v3Tuple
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
					a.ErrorIs(err, errV3Expired)
					a.Zero(r.wait)
					return
				}
				a.ErrorIs(err, errV3Lease)
				ack.lease = 600
				a.ErrorIs(r.registered(at.Add(1), c.id, ack, 0), errV3Lease)
				a.Zero(r.renew)
				a.Equal(start.Add(time.Duration(tc.wait)*time.Second), r.wait)
				_, err = r.matched(at.Add(2), c.id, ops[7].op)
				a.NoError(err)
			})
		}
	}
}

func TestV3RegistrationRenewal(t *testing.T) {
	a := require.New(t)
	now, client, _ := pairRecordsV3(t, capsV3())
	c, start := client.ch, now.Now()
	ops := examplesV3()
	reg, ack := ops[2].op, ops[3].op
	for _, tc := range []struct {
		role            byte
		seconds         uint32
		first, earliest time.Duration
	}{
		{v3Listen, 1, 500 * time.Millisecond, 450 * time.Millisecond},
		{v3Listen, 21, 10500 * time.Millisecond, 9450 * time.Millisecond},
		{v3Listen, 3600, 30 * time.Second, 27 * time.Second},
		{v3Dial, 20, 5 * time.Second, 4500 * time.Millisecond},
	} {
		reg.role, ack.lease = tc.role, tc.seconds
		for _, j := range []uint8{0, 1, 5, 10, 255} {
			r := timingV3(t, c, start, reg, time.Time{})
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
	reg.role, ack.lease = v3Dial, 20
	r := timingV3(t, c, start, reg, time.Time{})
	a.NoError(r.registered(start, c.id, ack, 0))
	a.NoError(r.refresh(r.renew, ops[5].op))
	ack.v3Tuple, ack.lease = ops[5].op.v3Tuple, 60
	a.NoError(r.registered(start.Add(6*time.Second), c.id, ack, 0))
	a.Equal(start.Add(30*time.Second), r.wait)
	a.Equal(r.wait, r.lease)
	a.Equal(start.Add(10*time.Second), r.renew)
}

func TestV3RegistrationEarlierCutoffs(t *testing.T) {
	limits := capsV3()
	limits.age = 20
	now, client, _ := pairRecordsV3(t, limits)
	c, start := client.ch, now.Now().Add(6*time.Second)
	ops := examplesV3()
	for _, bound := range []string{"age", "discovery", "invitation", "shortened"} {
		for _, role := range []byte{v3Listen, v3Dial} {
			if role == v3Dial && bound == "shortened" {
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
					r := timingV3(t, c, start, reg, discovery)
					a.NoError(r.registered(start, c.id, ack, 0))
					a.Equal(end, r.wait)
					a.Equal(end, r.lease)
					at := end.Add(delta)
					got, err := r.matched(at, c.id, match)
					if delta < 0 {
						a.NoError(err)
						a.Equal(v3Delivery{accepted: at, discovery: discovery}, got)
					} else {
						a.Error(err)
						a.Zero(got)
					}
					a.Zero(r.wait)
					// Original cutoffs also apply when Matched arrives first.
					r = timingV3(t, c, start, reg, discovery)
					got, err = r.matched(at, c.id, match)
					if delta < 0 {
						a.NoError(err)
						a.Equal(v3Delivery{accepted: at, discovery: discovery}, got)
					} else {
						a.Error(err)
						a.Zero(got)
					}
				})
			}
		}
	}
}

func TestV3RegistrationInvitation(t *testing.T) {
	a := require.New(t)
	limits := capsV3()
	limits.age = 90
	now, client, _ := pairRecordsV3(t, limits)
	c, start := client.ch, now.Now()
	p := addrPolicyV3(t, false)
	ops := examplesV3()
	issuer, dial, ack, match := ops[0].op, ops[1].op, ops[4].op, ops[8].op
	for _, tc := range []struct {
		reg  v3Operation
		link invitation.Window
	}{
		{issuer, invitation.Window{}},
		{issuer, linkForV3(t, dial)},
		{dial, linkForV3(t, issuer)},
		{dial, invitation.Window{}},
		{ops[2].op, linkForV3(t, issuer)},
	} {
		c.mu.Lock()
		r, err := c.registration(start, tc.reg, p, tc.link, time.Time{})
		c.mu.Unlock()
		a.ErrorIs(err, errV3Association)
		a.Nil(r)
	}
	// An issuer cannot advertise time beyond first Confirm + age.
	r := timingV3(t, c, start, issuer, time.Time{})
	a.ErrorIs(r.registered(start, c.id, ack, 0), invitation.ErrAcceptance)
	a.Zero(r.assoc.ref)
	a.Zero(r.wait)
	ack.expiry = uint64(start.Unix() + 90)
	r = timingV3(t, c, start, issuer, time.Time{})
	a.NoError(r.registered(start, c.id, ack, 0))
	a.Equal(ack.expiry, r.assoc.expiry)
	a.NoError(r.refresh(r.renew, ops[5].op))
	ack.v3Tuple = ops[5].op.v3Tuple
	ack.expiry--
	a.ErrorIs(r.registered(r.sent, c.id, ack, 0), errV3Association)
	ack.expiry++
	a.NoError(r.registered(r.sent, c.id, ack, 0))
	a.Equal(start.Add(90*time.Second), r.wait)
	// An imported invitation can outlive the local channel. Require
	// exact expiry and instance even when Matched is the first reply.
	r = timingV3(t, c, start, dial, time.Time{})
	match.role = v3Dial
	match.expiry--
	got, err := r.matched(start, c.id, match)
	a.ErrorIs(err, errV3Association)
	a.Zero(got)
	match.expiry++
	match.instance.value[1]++
	_, err = r.matched(start, c.id, match)
	a.ErrorIs(err, errV3Association)
	match.instance = dial.instance
	_, err = r.matched(start, c.id, match)
	a.NoError(err)
}

func TestV3RegistrationIsolation(t *testing.T) {
	a := require.New(t)
	now, client, _ := pairRecordsV3(t, capsV3())
	c, start := client.ch, now.Now()
	ops := examplesV3()
	reg, ack, match := ops[2].op, ops[3].op, ops[7].op
	first := timingV3(t, c, start, reg, time.Time{})
	reg.create++
	reg.operation++
	reg.rid.value[1]++
	second := timingV3(t, c, start, reg, time.Time{})
	a.ErrorIs(second.registered(start, c.id, ack, 0), errV3Association)
	a.ErrorIs(first.registered(start, v3ID{}, ack, 0), errV3Association)
	a.NoError(first.registered(start, c.id, ack, 0))
	a.NoError(first.check(start.Add(time.Second)))
	a.ErrorIs(first.check(start), errV3Clock)
	a.ErrorIs(first.check(start.Add(2*time.Second)), errV3Closed)
	a.Zero(first.lease)
	a.Zero(first.wait)
	match.v3Tuple = reg.v3Tuple
	_, err := second.matched(start.Add(time.Second), c.id, match)
	a.NoError(err)
	a.Equal("[redacted]", fmt.Sprintf("%#v", *second))
	third := timingV3(t, c, start, ops[2].op, time.Time{})
	third.stop()
	a.ErrorIs(third.registered(start, c.id, ack, 0), errV3Closed)
	_, err = third.matched(start, c.id, ops[7].op)
	a.ErrorIs(err, errV3Closed)
}

// Test-only owner. Hold one lock across opening, current eligibility,
// the final time sample and delivery. No socket or trust integration.
type timingOwnerV3 struct {
	mu      sync.Mutex
	client  v3Records
	reg     *v3Registration
	blocked bool
}

func (o *timingOwnerV3) receive(wire []byte, afterOpen func()) (v3Delivery, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	c := o.client.ch
	body, err := o.client.openReply(c.route, wire, &o.reg.assoc)
	if err != nil {
		return v3Delivery{}, err
	}
	if afterOpen != nil {
		afterOpen()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	at := c.clock.Now()
	if o.blocked || c.keys == nil || !c.limits.live(c.start, c.active, at) {
		o.reg.stop()
		return v3Delivery{}, errV3Closed
	}
	if body.kind == v3Registered {
		return v3Delivery{}, o.reg.registered(at, c.id, body, 0)
	}
	return o.reg.matched(at, c.id, body)
}

func TestV3RegistrationProtectedDelivery(t *testing.T) {
	a := require.New(t)
	now, client, server := pairRecordsV3(t, capsV3())
	start := now.Now()
	ops := examplesV3()
	reg, ack, match := ops[2].op, ops[3].op, ops[7].op
	r := timingV3(t, client.ch, start, reg, time.Time{})
	owner := timingOwnerV3{client: client, reg: r}
	ack.lease = 20
	wire := matchRecordV3(t, server, ack)
	bad := append([]byte(nil), wire...)
	bad[len(bad)-1] ^= 1
	_, err := owner.receive(bad, nil)
	a.ErrorIs(err, errV3Tag)
	a.Zero(r.lease)
	_, err = owner.receive(wire, nil)
	a.NoError(err)
	now.move(10 * time.Second)
	a.NoError(r.refresh(now.Now(), ops[5].op))
	now.move(9 * time.Second)
	// Commit at 19. A different registration cannot use this wait.
	wrong := match
	wrong.create++
	_, err = owner.receive(matchRecordV3(t, server, wrong), nil)
	a.ErrorIs(err, errV3Association)
	wire = matchRecordV3(t, server, match)
	retry := matchRecordV3(t, server, match)
	now.move(2 * time.Second)
	// Two fresh records race after the lease lapsed. Only one can
	// start the path, even if delivered in reverse record order.
	type result struct {
		got v3Delivery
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
			a.Equal(v3Delivery{accepted: start.Add(21 * time.Second)}, res.got)
		} else {
			a.ErrorIs(res.err, errV3Closed)
			a.Zero(res.got)
		}
	}
	a.Equal(1, accepted)
	a.Equal(match.match, r.assoc.match)
	_, err = owner.receive(wire, nil)
	a.ErrorIs(err, errV3Replay)
	_, err = owner.receive(matchRecordV3(t, server, ack), nil)
	a.ErrorIs(err, errV3Association)
}

func TestV3RegistrationFinalCheck(t *testing.T) {
	for _, event := range []string{"cancel", "supersede", "retire", "final record", "policy", "deadline", "idle"} {
		t.Run(event, func(t *testing.T) {
			a := require.New(t)
			limits := capsV3()
			if event == "final record" {
				limits.records = 1
			}
			if event == "idle" {
				limits.idle = 2
			}
			now, client, server := pairRecordsV3(t, limits)
			ops := examplesV3()
			reg, match := ops[2].op, ops[7].op
			r := timingV3(t, client.ch, now.Now(), reg, time.Time{})
			owner := timingOwnerV3{client: client, reg: r}
			wire := matchRecordV3(t, server, match)
			cause := errV3Closed
			got, err := owner.receive(wire, func() {
				switch event {
				case "cancel":
					r.stop()
				case "supersede":
					owner.blocked = true
				case "retire":
					client.close()
				case "policy":
					r.assoc.addresses = v3AddressPolicy{}
					cause = errV3Destination
				case "deadline":
					now.move(v3MatchWait)
					cause = errV3Expired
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

func TestV3RegistrationInvalidStart(t *testing.T) {
	a := require.New(t)
	now, client, server := pairRecordsV3(t, capsV3())
	start := now.Now()
	ops := examplesV3()
	reg := ops[2].op
	p := addrPolicyV3(t, false)
	begin := func(c *v3Channel, op v3Operation, discovery time.Time, want error) {
		t.Helper()
		c.mu.Lock()
		defer c.mu.Unlock()
		r, err := c.registration(start, op, p, invitation.Window{}, discovery)
		a.ErrorIs(err, want)
		a.Nil(r)
	}
	begin(server.ch, reg, time.Time{}, errV3Closed)
	begin(client.ch, reg, start, errV3Expired)
	begin(client.ch, ops[5].op, time.Time{}, errV3Operation)
	invalid := reg
	invalid.operation = 0
	begin(client.ch, invalid, time.Time{}, errV3Operation)
	p.broker = netip.AddrPort{}
	begin(client.ch, reg, time.Time{}, errV3Source)
	client.close()
	begin(client.ch, reg, time.Time{}, errV3Closed)
}

func BenchmarkV3RegistrationTiming(b *testing.B) {
	now, client, _ := pairRecordsV3(b, capsV3())
	start, at := now.Now(), now.Now().Add(21*time.Second)
	ops := examplesV3()
	ack, match := ops[3].op, ops[7].op
	ack.lease = 20
	template := timingV3(b, client.ch, start, ops[2].op, time.Time{})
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
