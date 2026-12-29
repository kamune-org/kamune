package broker

import (
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestRegistryRefusalIsolation(t *testing.T) {
	a := require.New(t)
	r, now := testRegistry(t, registryCaps())
	l := joinRegistry(t, r, now, clientAddr)
	d := joinRegistry(t, r, now, otherAddr)
	same := joinRegistry(t, r, now, clientAddr)
	reg := testRegister(1, roleListen, useOnce)
	accepted := l.single(t, reg, useOnce)
	held := r.waiting[reg.rid]
	dial := redeem(reg, accepted, 1)
	// Same channel and a second channel with the identical observed
	// endpoint must both fail to match.
	a.EqualValues(invalid, l.single(t, redeem(reg, accepted, 2), useOnce).reason)
	a.EqualValues(invalid, same.single(t, dial, useOnce).reason)
	for i, tc := range []struct {
		field string
		want  byte
	}{
		{"instance", unavailable}, {"created", invalid}, {"expiry", invalid},
		{"use", invalid}, {"role", busy}, {"expired claim", unavailable},
	} {
		bad := dial
		id := uint64(i + 1)
		switch tc.field {
		case "instance":
			bad.instance.value[1] ^= 1
		case "created":
			bad.created--
		case "expiry":
			bad.expiry--
		case "use":
			bad = testRegister(id, roleDial, useReusable)
		case "role":
			bad = reg
		case "expired claim":
			bad.rid.value[0]++
			bad.expiry = bad.created + 1
		}
		bad.create, bad.operation = id, id
		reply := d.single(t, bad, bad.use)
		a.Equal(refusalFor(bad.opTuple, tc.want), reply, tc.field)
		a.Same(held, r.waiting[reg.rid])
		a.NoError(held.lease.live(now.Now()))
	}
	// The invitation instance cannot stand in for an owner reference.
	wrong := testMutation(opWithdraw, reg, accepted, 2)
	wrong.ref.value = accepted.instance.value
	_, err := l.request(t, wrong)
	a.ErrorIs(err, errAssociation)
	_, err = d.request(t, testMutation(opWithdraw, reg, accepted, 2))
	a.ErrorIs(err, errAssociation)
	a.Same(held, r.waiting[reg.rid])
	dial.create, dial.operation = 7, 7
	a.EqualValues(opMatched, d.submit(t, dial).sender.result.body.kind)
}

func TestRegistryRestart(t *testing.T) {
	a := require.New(t)
	r, now := testRegistry(t, registryCaps())
	l := joinRegistry(t, r, now, clientAddr)
	reg := testRegister(1, roleListen, useOnce)
	original := l.single(t, reg, useOnce)
	oldDial := redeem(reg, original, 1)
	r.detach(l.service.ch)
	fresh, next := testRegistry(t, registryCaps())
	replacement := joinRegistry(t, fresh, next, clientAddr)
	d := joinRegistry(t, fresh, next, otherAddr)
	// Even if a client violates the fresh token rule and repeats
	// the RID, the lost service instance cannot be reconstructed.
	accepted := replacement.single(t, reg, useOnce)
	a.NotEqual(original.instance, accepted.instance)
	a.EqualValues(unavailable, d.single(t, oldDial, useOnce).reason)
	ready := fresh.waiting[reg.rid]
	a.Equal(accepted.instance, ready.grant.instance)
	match := d.submit(t, redeem(reg, accepted, 2))
	a.EqualValues(opMatched, match.sender.result.body.kind)
	a.Equal(accepted.instance, match.sender.result.body.instance)
	fresh.detach(d.service.ch)
	a.Len(fresh.instances, 1)
	a.Equal(match.waiting.result, replacement.submit(t, reg).sender.result)
	fresh.detach(replacement.service.ch)
	a.Empty(fresh.instances)
}

func TestRegistryQuotas(t *testing.T) {
	for _, limit := range []string{"IP", "network", "channel", "registry", "matches"} {
		t.Run(limit, func(t *testing.T) {
			a := require.New(t)
			cfg := registryCaps()
			reason := rateQuota
			switch limit {
			case "IP":
				cfg.perIP = 1
			case "network":
				cfg.perNetwork = 1
			case "channel":
				cfg.perChannel = 1
			case "registry":
				cfg.entries, reason = 1, capacity
			case "matches":
				cfg.matches, reason = 1, capacity
			}
			r, now := testRegistry(t, cfg)
			l := joinRegistry(t, r, now, clientAddr)
			other := otherAddr
			if limit == "network" {
				other = netip.MustParseAddrPort("192.0.2.99:2002")
			}
			d := joinRegistry(t, r, now, other)
			reg := testRegister(1, roleListen, useReusable)
			in := l.single(t, reg, useReusable)
			a.EqualValues(opRegistered, in.kind)
			rival := testRegister(1, roleListen, useReusable)
			rival.rid.value[2]++
			origin := d
			if limit == "channel" {
				origin = l
				rival.create, rival.operation = 2, 2
			}
			if limit == "registry" || limit == "matches" {
				rival = testRegister(1, roleDial, useReusable)
			}
			if limit == "matches" {
				out := d.submit(t, rival)
				a.EqualValues(opMatched, out.sender.result.body.kind)
				reg.create, reg.operation = 2, 2
				rival.create, rival.operation = 2, 2
				in = l.single(t, reg, useReusable)
				a.EqualValues(opRegistered, in.kind)
			}
			held := r.waiting[reg.rid]
			rejected := origin.single(t, rival, useReusable)
			a.Equal(refusalFor(rival.opTuple, reason), rejected)
			a.Same(held, r.waiting[reg.rid])
			a.Len(r.waiting, 1)
			a.Equal(1, r.ips[clientAddr.Addr()])
			if limit == "matches" {
				now.move(matchWait)
				a.NoError(r.sweep())
				a.Empty(r.matches)
			} else {
				out := l.single(t, testMutation(opWithdraw, reg, in, 2), useReusable)
				a.EqualValues(opWithdrawn, out.kind)
				a.Empty(r.networks)
				a.Empty(r.ips)
			}
			// A repeat is still the original refusal. Capacity now
			// permits a new operation with fresh identifiers.
			a.Equal(rejected, origin.single(t, rival, useReusable))
			rival.create++
			rival.operation++
			got := origin.submit(t, rival)
			if limit == "matches" {
				a.EqualValues(opMatched, got.sender.result.body.kind)
			} else {
				a.EqualValues(opRegistered, got.sender.result.body.kind)
			}
		})
	}
}

func TestRegistryAdmission(t *testing.T) {
	a := require.New(t)
	now := newTestClock()
	cfg := registryCaps()
	_, err := newRegistry(nil, cfg)
	a.ErrorIs(err, errLimit)
	cfg.history.ids = 0
	_, err = newRegistry(now, cfg)
	a.ErrorIs(err, errLimit)
	cfg = registryCaps()
	cfg.channels = 1
	r, now := testRegistry(t, cfg)
	a.ErrorIs(r.attach(nil), errClosed)
	r.detach(nil)
	l := joinRegistry(t, r, now, clientAddr)
	_, newService := recordsAt(t, clientRoute, otherAddr, now)
	a.ErrorIs(r.attach(newService.ch), errLimit)
	r.detach(l.service.ch)
	old := newService.ch.observed
	newService.ch.observed = [6]byte{}
	a.ErrorIs(r.attach(newService.ch), errSource)
	newService.ch.observed = old
	a.NoError(r.attach(newService.ch))
	a.NotNil(newService.ch.keys)
	r.detach(newService.ch)
	a.Nil(newService.ch.keys)
	a.Empty(r.byID)
}

func TestRegistrySweep(t *testing.T) {
	a := require.New(t)
	cfg := registryCaps()
	cfg.lease.interval = 20 * time.Second
	r, now := testRegistry(t, cfg)
	l := joinRegistry(t, r, now, clientAddr)
	for i := 1; i <= 2*sweepBatch+1; i++ {
		reg := testRegister(uint64(i), roleListen, useReusable)
		reg.rid.value[0] = byte(i)
		a.EqualValues(opRegistered, l.single(t, reg, useReusable).kind)
	}
	now.move(time.Second)
	a.NoError(r.sweep())
	now.move(19 * time.Second)
	a.NoError(r.sweep())
	a.Equal(sweepBatch+1, r.entries.Len())
	a.NoError(r.sweep())
	a.Equal(1, r.entries.Len())
	a.NoError(r.sweep())
	a.Empty(r.waiting)
	a.Empty(r.refs)
	a.Empty(r.networks)
	a.Empty(r.ips)
	a.Equal(2*sweepBatch+1, r.history.count)
	a.Zero(r.history.recent.Len())
	now.move(100 * time.Second)
	a.NoError(r.sweep())
	a.Empty(r.byID)
	a.Nil(l.service.ch.keys)
	a.Zero(r.history.count)
}

func TestRegistryGrantBoundaries(t *testing.T) {
	a := require.New(t)
	r, now := testRegistry(t, registryCaps())
	l := joinRegistry(t, r, now, clientAddr)
	start := now.Now()
	for _, tc := range []struct {
		create, created, expiry uint64
		reason                  byte
	}{
		{1, 1, 10, invalid}, // future
		{2, 0, 0, expired},  // already elapsed
		{3, 0, 1, expired},  // less than one whole second
	} {
		reg := testRegister(tc.create, roleListen, useOnce)
		reg.created = uint64(start.Unix()) - 1
		if tc.created != 0 {
			reg.created = uint64(start.Unix()) + tc.created
		}
		reg.expiry = uint64(start.Unix()) + tc.expiry
		if tc.create == 3 {
			now.move(1)
		}
		got := l.single(t, reg, useOnce)
		a.Equal(refusalFor(reg.opTuple, tc.reason), got)
		a.Empty(r.instances)
		a.Empty(r.waiting)
	}
	now.move(time.Second - 1)
	reg := testRegister(4, roleListen, useOnce)
	reg.expiry = uint64(now.Now().Unix() + 5)
	accepted := l.single(t, reg, useOnce)
	slot := r.waiting[reg.rid]
	a.EqualValues(5, accepted.lease)
	end := slot.lease.end
	now.move(5*time.Second - 1)
	refresh := testMutation(opRefresh, reg, accepted, 2)
	got := l.single(t, refresh, useOnce)
	a.Equal(refusalFor(refresh.opTuple, expired), got)
	a.Equal(end, slot.lease.end)
	a.EqualValues(2, slot.serial.number)
	a.Equal(got, l.single(t, refresh, useOnce))
	a.EqualValues(2, slot.serial.number)
	now.move(1)
	a.NoError(r.sweep())
	a.Empty(r.waiting)
}

func TestRegistryRecordBoundary(t *testing.T) {
	a := require.New(t)
	r, now := testRegistry(t, registryCaps())
	l := joinRegistry(t, r, now, clientAddr)
	c := l.service.ch
	_, err := r.receive(nil, c.route, nil)
	a.ErrorIs(err, errClosed)
	a.ErrorIs(r.attach(c), errClosed)
	reg := testRegister(1, roleListen, useReusable)
	bad := seal(t, l.client, []byte{opRegister})
	_, err = r.receive(c, c.route, bad)
	a.ErrorIs(err, errOperation)
	a.Zero(r.history.count)
	first := requestWire(t, l.client, reg)
	_, err = r.receive(c, clientRoute, first)
	a.ErrorIs(err, errSource)
	tampered := append([]byte(nil), first...)
	tampered[len(tampered)-1] ^= 1
	_, err = r.receive(c, c.route, tampered)
	a.ErrorIs(err, errTag)
	a.EqualValues(1, c.rx.records)
	out, err := r.receive(c, c.route, first)
	a.NoError(err)
	a.EqualValues(opRegistered, out.sender.result.body.kind)
	_, err = r.receive(c, c.route, first)
	a.ErrorIs(err, errReplay)
	a.Len(r.waiting, 1)
	// The last authenticated input retires the service keys. It
	// cannot make a new registration or return a cached success.
	c.limits.records = 3
	out, err = l.request(t, reg)
	a.ErrorIs(err, errClosed)
	a.Zero(out)
	a.Nil(c.keys)
	a.Empty(r.byID)
	a.Empty(r.waiting)
	a.Zero(r.history.count)
	_, err = r.receive(c, c.route, first)
	a.ErrorIs(err, errClosed)
}

func TestRegistryClockFailure(t *testing.T) {
	a := require.New(t)
	r, now := testRegistry(t, registryCaps())
	l := joinRegistry(t, r, now, clientAddr)
	reg := testRegister(1, roleListen, useOnce)
	a.EqualValues(opRegistered, l.single(t, reg, useOnce).kind)
	now.move(-1)
	a.ErrorIs(r.sweep(), errClock)
	now.move(time.Second)
	_, err := l.request(t, reg)
	a.ErrorIs(err, errClock)
	r.detach(l.service.ch)
	a.Empty(r.instances)
	a.Zero(r.history.count)
}
