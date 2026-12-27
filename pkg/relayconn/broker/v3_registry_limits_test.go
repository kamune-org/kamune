package broker

import (
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestV3RegistryRefusalIsolation(t *testing.T) {
	a := require.New(t)
	r, now := registryV3(t, registryCapsV3())
	l := joinRegistryV3(t, r, now, clientAddrV3)
	d := joinRegistryV3(t, r, now, otherAddrV3)
	same := joinRegistryV3(t, r, now, clientAddrV3)
	reg := registerV3(1, v3Listen, v3Once)
	accepted := l.single(t, reg, v3Once)
	held := r.waiting[reg.rid]
	dial := redeemV3(reg, accepted, 1)
	// Same channel and a second channel with the identical observed
	// endpoint must both fail to match.
	a.EqualValues(v3Invalid, l.single(t, redeemV3(reg, accepted, 2), v3Once).reason)
	a.EqualValues(v3Invalid, same.single(t, dial, v3Once).reason)
	for i, tc := range []struct {
		field string
		want  byte
	}{
		{"instance", v3Unavailable}, {"created", v3Invalid}, {"expiry", v3Invalid},
		{"use", v3Invalid}, {"role", v3Busy}, {"expired claim", v3Unavailable},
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
			bad = registerV3(id, v3Dial, v3Reuse)
		case "role":
			bad = reg
		case "expired claim":
			bad.rid.value[0]++
			bad.expiry = bad.created + 1
		}
		bad.create, bad.operation = id, id
		reply := d.single(t, bad, bad.use)
		a.Equal(refusalV3(bad.v3Tuple, tc.want), reply, tc.field)
		a.Same(held, r.waiting[reg.rid])
		a.NoError(held.lease.live(now.Now()))
	}
	// The invitation instance cannot stand in for an owner reference.
	wrong := mutationV3(v3Withdraw, reg, accepted, 2)
	wrong.ref.value = accepted.instance.value
	_, err := l.request(t, wrong)
	a.ErrorIs(err, errV3Association)
	_, err = d.request(t, mutationV3(v3Withdraw, reg, accepted, 2))
	a.ErrorIs(err, errV3Association)
	a.Same(held, r.waiting[reg.rid])
	dial.create, dial.operation = 7, 7
	a.EqualValues(v3Matched, d.submit(t, dial).sender.result.body.kind)
}

func TestV3RegistryRestart(t *testing.T) {
	a := require.New(t)
	r, now := registryV3(t, registryCapsV3())
	l := joinRegistryV3(t, r, now, clientAddrV3)
	reg := registerV3(1, v3Listen, v3Once)
	original := l.single(t, reg, v3Once)
	oldDial := redeemV3(reg, original, 1)
	r.detach(l.service.ch)
	fresh, next := registryV3(t, registryCapsV3())
	replacement := joinRegistryV3(t, fresh, next, clientAddrV3)
	d := joinRegistryV3(t, fresh, next, otherAddrV3)
	// Even if a client violates the fresh token rule and repeats
	// the RID, the lost service instance cannot be reconstructed.
	accepted := replacement.single(t, reg, v3Once)
	a.NotEqual(original.instance, accepted.instance)
	a.EqualValues(v3Unavailable, d.single(t, oldDial, v3Once).reason)
	ready := fresh.waiting[reg.rid]
	a.Equal(accepted.instance, ready.grant.instance)
	match := d.submit(t, redeemV3(reg, accepted, 2))
	a.EqualValues(v3Matched, match.sender.result.body.kind)
	a.Equal(accepted.instance, match.sender.result.body.instance)
	fresh.detach(d.service.ch)
	a.Len(fresh.instances, 1)
	a.Equal(match.waiting.result, replacement.submit(t, reg).sender.result)
	fresh.detach(replacement.service.ch)
	a.Empty(fresh.instances)
}

func TestV3RegistryQuotas(t *testing.T) {
	for _, limit := range []string{"IP", "network", "channel", "registry", "matches"} {
		t.Run(limit, func(t *testing.T) {
			a := require.New(t)
			cfg := registryCapsV3()
			reason := v3Quota
			switch limit {
			case "IP":
				cfg.perIP = 1
			case "network":
				cfg.perNetwork = 1
			case "channel":
				cfg.perChannel = 1
			case "registry":
				cfg.entries, reason = 1, v3Capacity
			case "matches":
				cfg.matches, reason = 1, v3Capacity
			}
			r, now := registryV3(t, cfg)
			l := joinRegistryV3(t, r, now, clientAddrV3)
			other := otherAddrV3
			if limit == "network" {
				other = netip.MustParseAddrPort("192.0.2.99:2002")
			}
			d := joinRegistryV3(t, r, now, other)
			reg := registerV3(1, v3Listen, v3Reuse)
			in := l.single(t, reg, v3Reuse)
			a.EqualValues(v3Registered, in.kind)
			rival := registerV3(1, v3Listen, v3Reuse)
			rival.rid.value[2]++
			origin := d
			if limit == "channel" {
				origin = l
				rival.create, rival.operation = 2, 2
			}
			if limit == "registry" || limit == "matches" {
				rival = registerV3(1, v3Dial, v3Reuse)
			}
			if limit == "matches" {
				out := d.submit(t, rival)
				a.EqualValues(v3Matched, out.sender.result.body.kind)
				reg.create, reg.operation = 2, 2
				rival.create, rival.operation = 2, 2
				in = l.single(t, reg, v3Reuse)
				a.EqualValues(v3Registered, in.kind)
			}
			held := r.waiting[reg.rid]
			rejected := origin.single(t, rival, v3Reuse)
			a.Equal(refusalV3(rival.v3Tuple, reason), rejected)
			a.Same(held, r.waiting[reg.rid])
			a.Len(r.waiting, 1)
			a.Equal(1, r.ips[clientAddrV3.Addr()])
			if limit == "matches" {
				now.move(v3MatchWait)
				a.NoError(r.sweep())
				a.Empty(r.matches)
			} else {
				out := l.single(t, mutationV3(v3Withdraw, reg, in, 2), v3Reuse)
				a.EqualValues(v3Withdrawn, out.kind)
				a.Empty(r.networks)
				a.Empty(r.ips)
			}
			// A repeat is still the original refusal. Capacity now
			// permits a new operation with fresh identifiers.
			a.Equal(rejected, origin.single(t, rival, v3Reuse))
			rival.create++
			rival.operation++
			got := origin.submit(t, rival)
			if limit == "matches" {
				a.EqualValues(v3Matched, got.sender.result.body.kind)
			} else {
				a.EqualValues(v3Registered, got.sender.result.body.kind)
			}
		})
	}
}

func TestV3RegistryAdmission(t *testing.T) {
	a := require.New(t)
	now := timeV3()
	cfg := registryCapsV3()
	_, err := newRegistryV3(nil, cfg)
	a.ErrorIs(err, errV3Limit)
	cfg.history.ids = 0
	_, err = newRegistryV3(now, cfg)
	a.ErrorIs(err, errV3Limit)
	cfg = registryCapsV3()
	cfg.channels = 1
	r, now := registryV3(t, cfg)
	a.ErrorIs(r.attach(nil), errV3Closed)
	r.detach(nil)
	l := joinRegistryV3(t, r, now, clientAddrV3)
	_, newService := recordsAtV3(t, clientRouteV3, otherAddrV3, now)
	a.ErrorIs(r.attach(newService.ch), errV3Limit)
	r.detach(l.service.ch)
	old := newService.ch.observed
	newService.ch.observed = [6]byte{}
	a.ErrorIs(r.attach(newService.ch), errV3Source)
	newService.ch.observed = old
	a.NoError(r.attach(newService.ch))
	a.NotNil(newService.ch.keys)
	r.detach(newService.ch)
	a.Nil(newService.ch.keys)
	a.Empty(r.byID)
}

func TestV3RegistrySweep(t *testing.T) {
	a := require.New(t)
	cfg := registryCapsV3()
	cfg.lease.interval = 20 * time.Second
	r, now := registryV3(t, cfg)
	l := joinRegistryV3(t, r, now, clientAddrV3)
	for i := 1; i <= 2*v3SweepBatch+1; i++ {
		reg := registerV3(uint64(i), v3Listen, v3Reuse)
		reg.rid.value[0] = byte(i)
		a.EqualValues(v3Registered, l.single(t, reg, v3Reuse).kind)
	}
	now.move(time.Second)
	a.NoError(r.sweep())
	now.move(19 * time.Second)
	a.NoError(r.sweep())
	a.Equal(v3SweepBatch+1, r.entries.Len())
	a.NoError(r.sweep())
	a.Equal(1, r.entries.Len())
	a.NoError(r.sweep())
	a.Empty(r.waiting)
	a.Empty(r.refs)
	a.Empty(r.networks)
	a.Empty(r.ips)
	a.Equal(2*v3SweepBatch+1, r.history.count)
	a.Zero(r.history.recent.Len())
	now.move(100 * time.Second)
	a.NoError(r.sweep())
	a.Empty(r.byID)
	a.Nil(l.service.ch.keys)
	a.Zero(r.history.count)
}

func TestV3RegistryGrantBoundaries(t *testing.T) {
	a := require.New(t)
	r, now := registryV3(t, registryCapsV3())
	l := joinRegistryV3(t, r, now, clientAddrV3)
	start := now.Now()
	for _, tc := range []struct {
		create, created, expiry uint64
		reason                  byte
	}{
		{1, 1, 10, v3Invalid}, // future
		{2, 0, 0, v3Expired},  // already elapsed
		{3, 0, 1, v3Expired},  // less than one whole second
	} {
		reg := registerV3(tc.create, v3Listen, v3Once)
		reg.created = uint64(start.Unix()) - 1
		if tc.created != 0 {
			reg.created = uint64(start.Unix()) + tc.created
		}
		reg.expiry = uint64(start.Unix()) + tc.expiry
		if tc.create == 3 {
			now.move(1)
		}
		got := l.single(t, reg, v3Once)
		a.Equal(refusalV3(reg.v3Tuple, tc.reason), got)
		a.Empty(r.instances)
		a.Empty(r.waiting)
	}
	now.move(time.Second - 1)
	reg := registerV3(4, v3Listen, v3Once)
	reg.expiry = uint64(now.Now().Unix() + 5)
	accepted := l.single(t, reg, v3Once)
	slot := r.waiting[reg.rid]
	a.EqualValues(5, accepted.lease)
	end := slot.lease.end
	now.move(5*time.Second - 1)
	refresh := mutationV3(v3Refresh, reg, accepted, 2)
	got := l.single(t, refresh, v3Once)
	a.Equal(refusalV3(refresh.v3Tuple, v3Expired), got)
	a.Equal(end, slot.lease.end)
	a.EqualValues(2, slot.serial.number)
	a.Equal(got, l.single(t, refresh, v3Once))
	a.EqualValues(2, slot.serial.number)
	now.move(1)
	a.NoError(r.sweep())
	a.Empty(r.waiting)
}

func TestV3RegistryRecordBoundary(t *testing.T) {
	a := require.New(t)
	r, now := registryV3(t, registryCapsV3())
	l := joinRegistryV3(t, r, now, clientAddrV3)
	c := l.service.ch
	_, err := r.receive(nil, c.route, nil)
	a.ErrorIs(err, errV3Closed)
	a.ErrorIs(r.attach(c), errV3Closed)
	reg := registerV3(1, v3Listen, v3Reuse)
	bad := sealV3(t, l.client, []byte{v3Register})
	_, err = r.receive(c, c.route, bad)
	a.ErrorIs(err, errV3Operation)
	a.Zero(r.history.count)
	first := requestWireV3(t, l.client, reg)
	_, err = r.receive(c, clientRouteV3, first)
	a.ErrorIs(err, errV3Source)
	tampered := append([]byte(nil), first...)
	tampered[len(tampered)-1] ^= 1
	_, err = r.receive(c, c.route, tampered)
	a.ErrorIs(err, errV3Tag)
	a.EqualValues(1, c.rx.records)
	out, err := r.receive(c, c.route, first)
	a.NoError(err)
	a.EqualValues(v3Registered, out.sender.result.body.kind)
	_, err = r.receive(c, c.route, first)
	a.ErrorIs(err, errV3Replay)
	a.Len(r.waiting, 1)
	// The last authenticated input retires the service keys. It
	// cannot make a new registration or return a cached success.
	c.limits.records = 3
	out, err = l.request(t, reg)
	a.ErrorIs(err, errV3Closed)
	a.Zero(out)
	a.Nil(c.keys)
	a.Empty(r.byID)
	a.Empty(r.waiting)
	a.Zero(r.history.count)
	_, err = r.receive(c, c.route, first)
	a.ErrorIs(err, errV3Closed)
}

func TestV3RegistryClockFailure(t *testing.T) {
	a := require.New(t)
	r, now := registryV3(t, registryCapsV3())
	l := joinRegistryV3(t, r, now, clientAddrV3)
	reg := registerV3(1, v3Listen, v3Once)
	a.EqualValues(v3Registered, l.single(t, reg, v3Once).kind)
	now.move(-1)
	a.ErrorIs(r.sweep(), errV3Clock)
	now.move(time.Second)
	_, err := l.request(t, reg)
	a.ErrorIs(err, errV3Clock)
	r.detach(l.service.ch)
	a.Empty(r.instances)
	a.Zero(r.history.count)
}
