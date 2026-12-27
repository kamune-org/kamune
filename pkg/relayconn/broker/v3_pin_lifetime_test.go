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

func pinListenerV3(t testing.TB) (engine.V3TestBrokers, *udptest.Net, *pinnedV3) {
	t.Helper()
	b := pinPortV3(t)
	n := udptest.New()
	s := serveV3(t, socketV3(t, n, serverAddrV3))
	goal := pinTargetV3(t, s.local, engine.V3TestListen)
	d := pinEndpointV3(t, socketV3(t, n, clientAddrV3), s.local, goal.Role)
	return b, n, pinOpenV3(t, d, pinBeginV3(t, b, goal, s.signer.Identity()))
}

func TestV3PinnedReaderRetirement(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		b, n, live := pinListenerV3(t)
		d := live.driver
		_, err := live.records.seal(d.endpoint.route, []byte{1})
		a.ErrorIs(err, errV3Closed)
		_, err = live.records.open(d.endpoint.route, nil)
		a.ErrorIs(err, errV3Closed)
		result := make(chan error, 1)
		go func() {
			_, err := live.read(t.Context())
			result <- err
		}()
		synctest.Wait()
		_, err = live.read(t.Context())
		a.ErrorIs(err, errV3Flight)
		n.Inject(otherAddrV3, clientAddrV3, []byte("independent"))
		live.close()
		a.ErrorIs(<-result, errV3Closed)
		a.Nil(live.records.ch.keys)
		goal := pinTargetV3(t, serverAddrV3, d.role)
		goal.Automatic = true
		fresh := pinOpenV3(t, d, pinBeginV3(t, b, goal, attest.PublicIdentity{}))
		a.Equal(live.channel.Socket, fresh.channel.Socket)
		a.NotEqual(live.channel.Attempt, fresh.channel.Attempt)
		event, err := live.read(t.Context())
		a.ErrorIs(err, errV3Closed)
		a.Zero(event)
		pc := d.endpoint.PacketConn()
		a.NoError(pc.SetReadDeadline(time.Now().Add(time.Second)))
		receivedV3(t, pc, otherAddrV3, []byte("independent"))
		live.close()
		_, err = fresh.serviceID()
		a.NoError(err)
	})
}

func TestV3PinnedBoundOwner(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(o *v3ClientOwner)
	}{
		{"dial role", func(o *v3ClientOwner) { o.role = v3Dial }},
		{"socket generation", func(o *v3ClientOwner) { o.route.socket++; o.c.route = o.route }},
		{"service", func(o *v3ClientOwner) { o.service[0]++; o.c.binding.service = o.service }},
		{"channel", func(o *v3ClientOwner) { o.c.id[0]++ }},
		{"self", func(o *v3ClientOwner) { o.c.observed[0]++ }},
		{"first confirm", func(o *v3ClientOwner) { o.c.start = o.c.start.Add(-time.Second) }},
		{"limits", func(o *v3ClientOwner) { o.c.limits.records-- }},
		{"private policy", func(o *v3ClientOwner) { o.policy.private = true }},
		{"broadcasts", func(o *v3ClientOwner) { o.policy.broadcasts[netip.MustParseAddr("192.0.2.255")] = struct{}{} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := require.New(t)
			_, _, live := pinListenerV3(t)
			o := live.owner
			o.c.mu.Lock()
			tc.change(o)
			err := o.check()
			o.c.mu.Unlock()
			a.ErrorIs(err, errV3Trust)
			<-live.done
			a.Nil(o.c.keys)
			_, err = live.serviceID()
			a.ErrorIs(err, errV3Closed)
		})
	}
}

func TestV3PinnedSynchronousLoss(t *testing.T) {
	a := require.New(t)
	_, _, live := pinListenerV3(t)
	o := live.owner
	o.c.mu.Lock()
	// Delay asynchronous key disposal until after the active check.
	// No store lock is acquired by this channel owner.
	go live.grant.Close()
	<-live.grant.Done()
	err := o.check()
	o.c.mu.Unlock()
	a.ErrorIs(err, errV3Trust)
	<-live.done
	a.Nil(o.c.keys)
}
