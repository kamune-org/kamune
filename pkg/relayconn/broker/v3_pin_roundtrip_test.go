//go:build kamune_v3_integration

package broker

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/peercred"
	"github.com/kamune-org/kamune/internal/serviceaddr"
	"github.com/kamune-org/kamune/internal/servicepin"
	"github.com/kamune-org/kamune/internal/udppath/udptest"
	"github.com/kamune-org/kamune/pkg/attest"
)

func pinPortV3(t testing.TB) engine.V3TestBrokers {
	t.Helper()
	o, err := engine.V3TestMemory()
	a := require.New(t)
	a.NoError(err)
	t.Cleanup(func() { a.NoError(o.Close()) })
	return o.Brokers
}

func pinTargetV3(t testing.TB, remote netip.AddrPort, role engine.V3TestBrokerRole) engine.V3TestBrokerTarget {
	t.Helper()
	addr, err := serviceaddr.Parse("udp://"+remote.String(), serviceaddr.Broker, serviceaddr.Manual)
	require.New(t).NoError(err)
	return engine.V3TestBrokerTarget{Address: addr, Role: role, Installation: servicepin.Installation{3}}
}

func pinEndpointV3(t testing.TB, pc net.PacketConn, remote netip.AddrPort, role engine.V3TestBrokerRole) *pinDriverV3 {
	t.Helper()
	e, err := openEndpointV3(pc, remote, pauseV3)
	require.New(t).NoError(err)
	t.Cleanup(func() { _ = e.Close() })
	return &pinDriverV3{endpoint: e, role: role}
}

func pinOpenV3(t testing.TB, d *pinDriverV3, setup engine.V3TestBrokerSetup) *pinnedV3 {
	t.Helper()
	a := require.New(t)
	live, q, err := d.connect(setup)
	a.NoError(err)
	t.Cleanup(live.close)
	a.Zero(q)
	a.Equal(d.endpoint.route, live.records.ch.route)
	a.Equal(live.channel.First, live.records.ch.start)
	a.Equal(live.channel.First, live.records.ch.active)
	a.Equal(live.channel.Channel, [16]byte(live.records.ch.id))
	return live
}

func pinBeginV3(t testing.TB, b engine.V3TestBrokers, target engine.V3TestBrokerTarget, id attest.PublicIdentity) engine.V3TestBrokerSetup {
	t.Helper()
	setup, err := b.Begin(t.Context(), target, id)
	require.New(t).NoError(err)
	t.Cleanup(setup.Cancel)
	return setup
}

func otherDeploymentV3(t testing.TB) peercred.Deployment {
	t.Helper()
	d, err := peercred.DeploymentFromSeeds(bytes.Repeat([]byte{8}, 32), bytes.Repeat([]byte{9}, 32))
	require.New(t).NoError(err)
	t.Cleanup(d.Close)
	return d
}

func TestV3PinnedDiscoveryAndLostReady(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		b := pinPortV3(t)
		n := udptest.New()
		s := serveV3(t, socketV3(t, n, serverAddrV3))
		id := s.signer.Identity()
		d := pinEndpointV3(t, socketV3(t, n, clientAddrV3), s.local, engine.V3TestListen)
		goal := pinTargetV3(t, s.local, d.role)
		var mu sync.Mutex
		var probes, confirms [][]byte
		var records, ready int
		var first time.Time
		n.SetFilter(func(from, to netip.AddrPort, raw []byte) int {
			if len(raw) < v3Header {
				return 1
			}
			mu.Lock()
			defer mu.Unlock()
			switch raw[5] {
			case v3Probe:
				probes = append(probes, bytes.Clone(raw))
			case v3Confirm:
				if len(confirms) == 0 {
					first = time.Now()
				}
				confirms = append(confirms, bytes.Clone(raw))
			case v3Ready:
				ready++
				if ready == 1 {
					return 0
				}
			case v3Record:
				records++
			}
			return 1
		})
		discovery := pinBeginV3(t, b, goal, attest.PublicIdentity{})
		live, q, err := d.connect(discovery)
		a.ErrorIs(err, engine.ErrV3ApprovalRequired)
		a.Nil(live)
		a.Equal(id, q.Candidate())
		synctest.Wait()
		func() {
			mu.Lock()
			defer mu.Unlock()
			a.Len(probes, 1)
			a.Empty(confirms)
			a.Zero(ready)
			a.Zero(records)
		}()
		// No handshake budget is being renewed while verifying.
		time.Sleep(20 * time.Second)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		fresh, err := b.Approve(q, id)
		a.NoError(err)
		live = pinOpenV3(t, d, fresh)
		synctest.Wait()
		func() {
			mu.Lock()
			defer mu.Unlock()
			a.Len(probes, 2)
			a.NotEqual(probes[0][6:v3Header], probes[1][6:v3Header])
			a.NotEqual(probes[0][v3Header:], probes[1][v3Header:])
			a.Len(confirms, 2)
			a.Equal(confirms[0], confirms[1])
			a.Equal(2, ready)
			a.Zero(records)
			a.Equal(first, live.channel.First)
		}()
		a.GreaterOrEqual(time.Since(live.channel.First), 500*time.Millisecond)
		s.mu.Lock()
		server := s.entries[live.channel.Attempt].channel
		s.mu.Unlock()
		a.Equal(server.id, live.records.ch.id)
		func() {
			server.mu.Lock()
			defer server.mu.Unlock()
			client := live.records.ch
			client.mu.Lock()
			defer client.mu.Unlock()
			a.NotNil(server.keys)
			a.NotNil(client.keys)
			a.True(*server.keys == *client.keys)
		}()
		want, err := id.BrokerServiceID()
		a.NoError(err)
		got, err := live.grant.ServiceID(ctx, live.channel)
		a.NoError(err)
		a.Equal(want, got)
		a.Equal(want, live.records.ch.binding.service)
		cancel()
		_, _, err = d.connect(discovery)
		a.ErrorIs(err, errV3Flight)
		time.Sleep(time.Until(live.channel.First.Add(120*time.Second)) - 1)
		synctest.Wait()
		live.records.ch.mu.Lock()
		available := live.records.ch.keys != nil
		live.records.ch.mu.Unlock()
		a.True(available)
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		<-live.done
		a.Nil(live.records.ch.keys)
		goal.Automatic = true
		again := pinOpenV3(t, d, pinBeginV3(t, b, goal, attest.PublicIdentity{}))
		a.NotEqual(live.channel.Attempt, again.channel.Attempt)
		a.NotEqual(live.channel.Channel, again.channel.Channel)
		a.NoError(d.endpoint.Close())
		<-again.done
		a.Nil(again.records.ch.keys)
	})
}

func TestV3PinnedWireRejection(t *testing.T) {
	for _, tc := range []struct {
		name    string
		offset  int
		confirm int32
		want    error
	}{
		{"first proof", v3ProofAt, 0, errV3Proof},
		{"second proof", v3ProofAt + 64, 0, errV3Proof},
		{"finished", v3FinishedAt, 0, errV3Finished},
		{"ready", -1, 1, errV3Ready},
		{"other deployment", -1, 0, engine.ErrV3ServiceTrust},
		{"cancel at confirm", -1, 1, context.Canceled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := require.New(t)
			b := pinPortV3(t)
			n := udptest.New()
			s := serveV3(t, socketV3(t, n, serverAddrV3))
			goal := pinTargetV3(t, s.local, engine.V3TestDial)
			d := pinEndpointV3(t, socketV3(t, n, clientAddrV3), s.local, goal.Role)
			id := s.signer.Identity()
			if tc.name == "other deployment" {
				id = otherDeploymentV3(t).Identity()
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			setup, err := b.Begin(ctx, goal, id)
			a.NoError(err)
			var confirms, records atomic.Int32
			n.SetFilter(func(from, to netip.AddrPort, raw []byte) int {
				packet, err := parseV3(raw)
				if err != nil {
					return 1
				}
				switch packet.kind {
				case v3Server:
					if tc.offset >= 0 && int(raw[v3SOffset-4]) == tc.offset/v3Split {
						raw[v3SOffset+tc.offset%v3Split] ^= 1
					}
				case v3Ready:
					if tc.name == "ready" {
						raw[len(raw)-1] ^= 1
					}
				case v3Confirm:
					confirms.Add(1)
					if tc.name == "cancel at confirm" {
						cancel()
					}
				case v3Record:
					records.Add(1)
				}
				return 1
			})
			live, q, err := d.connect(setup)
			a.ErrorIs(err, tc.want)
			a.Nil(live)
			a.Zero(q)
			a.Equal(tc.confirm, confirms.Load())
			a.Zero(records.Load())
			_, _, err = d.connect(setup)
			a.ErrorIs(err, errV3Flight)
			goal.Automatic = true
			_, err = b.Begin(t.Context(), goal, id)
			a.ErrorIs(err, engine.ErrV3ServiceTrust)
		})
	}
}

func TestV3PinnedReplacement(t *testing.T) {
	a := require.New(t)
	b := pinPortV3(t)
	n := udptest.New()
	s := serveV3(t, socketV3(t, n, serverAddrV3))
	fresh := otherDeploymentV3(t)
	alternate := netip.MustParseAddrPort("198.51.100.2:3001")
	serveAsV3(t, socketV3(t, n, alternate), fresh.Broker())
	goal := pinTargetV3(t, s.local, engine.V3TestListen)
	d := pinEndpointV3(t, socketV3(t, n, clientAddrV3), s.local, goal.Role)
	old := pinOpenV3(t, d, pinBeginV3(t, b, goal, s.signer.Identity()))
	replace := pinTargetV3(t, alternate, engine.V3TestListen)
	next := pinEndpointV3(t, socketV3(t, n, otherAddrV3), alternate, replace.Role)
	// A valid proof for a different identity is never an implicit
	// request to change the selected installation.
	out, q, err := next.connect(pinBeginV3(t, b, replace, attest.PublicIdentity{}))
	a.ErrorIs(err, engine.ErrV3ServiceTrust)
	a.Nil(out)
	a.Zero(q)
	q, err = b.Replace(t.Context(), replace, fresh.Identity())
	a.NoError(err)
	setup, err := b.Approve(q, fresh.Identity())
	a.NoError(err)
	_, err = old.grant.ServiceID(t.Context(), old.channel)
	a.NoError(err)
	current := pinOpenV3(t, next, setup)
	<-old.done
	a.Nil(old.records.ch.keys)
	_, err = old.grant.ServiceID(t.Context(), old.channel)
	a.ErrorIs(err, engine.ErrV3Grant)
	a.Equal(fresh.Identity(), current.channel.Identity)
	_, err = b.Begin(t.Context(), goal, s.signer.Identity())
	a.ErrorIs(err, engine.ErrV3ServiceTrust)
	// Retiring the service must not take an independent peer
	// transport down on either UDP socket.
	for _, driver := range []*pinDriverV3{d, next} {
		payload := []byte("unrelated peer path")
		n.Inject(netip.MustParseAddrPort("192.0.2.7:6001"), driver.endpoint.route.local, payload)
		pc := driver.endpoint.PacketConn()
		a.NoError(pc.SetReadDeadline(time.Now().Add(time.Second)))
		receivedV3(t, pc, netip.MustParseAddrPort("192.0.2.7:6001"), payload)
	}
	old.close()
	_, err = current.grant.ServiceID(t.Context(), current.channel)
	a.NoError(err)
}

// The first socket releases Confirm, but the second wins the local
// decision. Its stale Ready cannot install keys on the next attempt.
func TestV3PinnedStaleReady(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		b := pinPortV3(t)
		n := udptest.New()
		s := serveV3(t, socketV3(t, n, serverAddrV3))
		id := s.signer.Identity()
		goal := pinTargetV3(t, s.local, engine.V3TestListen)
		left := pinEndpointV3(t, socketV3(t, n, clientAddrV3), s.local, goal.Role)
		right := pinEndpointV3(t, socketV3(t, n, otherAddrV3), s.local, goal.Role)
		held := make(chan []byte, 1)
		n.SetFilter(func(from, to netip.AddrPort, raw []byte) int {
			if to == clientAddrV3 && raw[5] == v3Ready {
				select {
				case held <- bytes.Clone(raw):
				default:
				}
				return 0
			}
			return 1
		})
		first := pinBeginV3(t, b, goal, id)
		second := pinBeginV3(t, b, goal, id)
		result := make(chan error, 1)
		go func() {
			live, _, err := left.connect(first)
			if live != nil {
				live.close()
			}
			result <- err
		}()
		stale := <-held
		synctest.Wait()
		win := pinOpenV3(t, right, second)
		a.ErrorIs(<-result, context.Canceled)
		n.SetFilter(nil)
		n.Inject(s.local, clientAddrV3, stale)
		_, _, err := left.connect(first)
		a.ErrorIs(err, engine.ErrV3Request)
		next := pinOpenV3(t, left, pinBeginV3(t, b, goal, attest.PublicIdentity{}))
		a.NotEqual(next.channel.Attempt, [16]byte(stale[6:v3Header]))
		a.NotEqual(next.channel.Channel, [16]byte(stale[v3Header:38]))
		a.NotEqual(next.channel.Attempt, win.channel.Attempt)
		a.NotEqual(next.channel.Channel, win.channel.Channel)
		_, err = win.grant.ServiceID(t.Context(), win.channel)
		a.NoError(err)
	})
}

func TestV3PinnedEndpointBinding(t *testing.T) {
	b := pinPortV3(t)
	n := udptest.New()
	s := serveV3(t, socketV3(t, n, serverAddrV3))
	d := pinEndpointV3(t, socketV3(t, n, clientAddrV3), s.local, engine.V3TestListen)
	var attempts atomic.Int32
	n.SetFilter(func(from, to netip.AddrPort, _ []byte) int {
		attempts.Add(1)
		return 1
	})
	a := require.New(t)
	for _, goal := range []engine.V3TestBrokerTarget{
		pinTargetV3(t, s.local, engine.V3TestDial),
		pinTargetV3(t, otherAddrV3, engine.V3TestListen),
	} {
		setup := pinBeginV3(t, b, goal, s.signer.Identity())
		_, _, err := d.connect(setup)
		a.ErrorIs(err, engine.ErrV3ServiceTrust)
	}
	goal := pinTargetV3(t, s.local, d.role)
	setup := pinBeginV3(t, b, goal, s.signer.Identity())
	a.NoError(d.endpoint.Close())
	_, _, err := d.connect(setup)
	a.ErrorIs(err, engine.ErrV3ServiceTrust)
	a.Zero(attempts.Load())
}
