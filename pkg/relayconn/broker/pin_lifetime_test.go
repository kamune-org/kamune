//go:build kamune_v3_integration

package broker

import (
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/udppath/udptest"
	"github.com/kamune-org/kamune/pkg/attest"
)

func pinListener(t testing.TB) (engine.V3Brokers, *udptest.Net, *pinned) {
	t.Helper()
	b := pinPort(t)
	n := udptest.New()
	s := serve(t, testSocket(t, n, serverAddr))
	goal := pinTarget(t, s.local, engine.V3Listen)
	d := pinEndpoint(t, testSocket(t, n, clientAddr), s.local, goal.Role)
	return b, n, pinOpen(t, d, pinBegin(t, b, goal, s.signer.Identity()))
}

func TestPinnedReaderRetirement(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		b, n, live := pinListener(t)
		d := live.driver
		_, err := live.records.seal(d.endpoint.route, []byte{1})
		a.ErrorIs(err, errClosed)
		_, err = live.records.open(d.endpoint.route, nil)
		a.ErrorIs(err, errClosed)
		result := make(chan error, 1)
		go func() {
			_, err := live.read(t.Context())
			result <- err
		}()
		synctest.Wait()
		_, err = live.read(t.Context())
		a.ErrorIs(err, errFlight)
		n.Inject(otherAddr, clientAddr, []byte("independent"))
		live.close()
		a.ErrorIs(<-result, errClosed)
		a.Nil(live.records.ch.keys)
		goal := pinTarget(t, serverAddr, d.role)
		goal.Automatic = true
		fresh := pinOpen(t, d, pinBegin(t, b, goal, attest.PublicIdentity{}))
		a.Equal(live.channel.Socket, fresh.channel.Socket)
		a.NotEqual(live.channel.Attempt, fresh.channel.Attempt)
		event, err := live.read(t.Context())
		a.ErrorIs(err, errClosed)
		a.Zero(event)
		pc := d.endpoint.PacketConn()
		a.NoError(pc.SetReadDeadline(time.Now().Add(time.Second)))
		received(t, pc, otherAddr, []byte("independent"))
		live.close()
		_, err = fresh.serviceID()
		a.NoError(err)
	})
}

func TestPinnedBoundOwner(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(o *clientOwner)
	}{
		{"dial role", func(o *clientOwner) { o.role = roleDial }},
		{"socket generation", func(o *clientOwner) { o.route.socket++; o.c.route = o.route }},
		{"service", func(o *clientOwner) { o.service[0]++; o.c.binding.service = o.service }},
		{"channel", func(o *clientOwner) { o.c.id[0]++ }},
		{"self", func(o *clientOwner) { o.c.observed[0]++ }},
		{"first confirm", func(o *clientOwner) { o.c.start = o.c.start.Add(-time.Second) }},
		{"limits", func(o *clientOwner) { o.c.limits.records-- }},
		{"private policy", func(o *clientOwner) { o.policy.private = true }},
		{"broadcasts", func(o *clientOwner) { o.policy.broadcasts[netip.MustParseAddr("192.0.2.255")] = struct{}{} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := require.New(t)
			_, _, live := pinListener(t)
			o := live.owner
			o.c.mu.Lock()
			tc.change(o)
			err := o.check()
			o.c.mu.Unlock()
			a.ErrorIs(err, errTrust)
			<-live.done
			a.Nil(o.c.keys)
			_, err = live.serviceID()
			a.ErrorIs(err, errClosed)
		})
	}
}

func TestPinnedSynchronousLoss(t *testing.T) {
	a := require.New(t)
	_, _, live := pinListener(t)
	o := live.owner
	o.c.mu.Lock()
	// Delay asynchronous key disposal until after the active check.
	// No store lock is acquired by this channel owner.
	go live.grant.Close()
	<-live.grant.Done()
	err := o.check()
	o.c.mu.Unlock()
	a.ErrorIs(err, errTrust)
	<-live.done
	a.Nil(o.c.keys)
}
