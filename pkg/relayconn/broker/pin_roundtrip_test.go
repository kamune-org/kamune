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

func pinPort(t testing.TB) engine.Brokers {
	t.Helper()
	o, err := engine.TestMemory()
	a := require.New(t)
	a.NoError(err)
	t.Cleanup(func() { a.NoError(o.Close()) })
	return o.Brokers
}

func pinTarget(t testing.TB, remote netip.AddrPort, role engine.BrokerRole) engine.BrokerTarget {
	t.Helper()
	addr, err := serviceaddr.Parse("udp://"+remote.String(), serviceaddr.Broker, serviceaddr.Manual)
	require.New(t).NoError(err)
	return engine.BrokerTarget{Address: addr, Role: role, Installation: servicepin.Installation{3}}
}

func pinEndpoint(t testing.TB, pc net.PacketConn, remote netip.AddrPort, role engine.BrokerRole) *pinDriver {
	t.Helper()
	e, err := openEndpoint(pc, remote, pause)
	require.New(t).NoError(err)
	t.Cleanup(func() { _ = e.Close() })
	policy, err := (addressConfig{}).bind(remote, nil)
	require.New(t).NoError(err)
	return &pinDriver{endpoint: e, role: role, policy: policy}
}

func pinOpen(t testing.TB, d *pinDriver, setup engine.BrokerSetup) *pinned {
	t.Helper()
	a := require.New(t)
	live, q, err := d.connect(t.Context(), setup)
	a.NoError(err)
	t.Cleanup(live.close)
	a.Zero(q)
	a.Equal(d.endpoint.route, live.records.ch.route)
	a.Equal(live.channel.First, live.records.ch.start)
	a.Equal(live.channel.First, live.records.ch.active)
	a.Equal(live.channel.Channel, [16]byte(live.records.ch.id))
	return live
}

func pinBegin(t testing.TB, b engine.Brokers, target engine.BrokerTarget, id attest.PublicIdentity) engine.BrokerSetup {
	t.Helper()
	setup, err := b.Begin(t.Context(), target, id)
	require.New(t).NoError(err)
	t.Cleanup(setup.Cancel)
	return setup
}

func otherDeployment(t testing.TB) peercred.Deployment {
	t.Helper()
	d, err := peercred.DeploymentFromSeeds(bytes.Repeat([]byte{8}, 32), bytes.Repeat([]byte{9}, 32))
	require.New(t).NoError(err)
	t.Cleanup(d.Close)
	return d
}

func TestPinnedDiscoveryAndLostReady(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		b := pinPort(t)
		n := udptest.New()
		s := serve(t, testSocket(t, n, serverAddr))
		id := s.signer.Identity()
		d := pinEndpoint(t, testSocket(t, n, clientAddr), s.local, engine.Listen)
		goal := pinTarget(t, s.local, d.role)
		var mu sync.Mutex
		var probes, confirms [][]byte
		var records, ready int
		var first time.Time
		n.SetFilter(func(from, to netip.AddrPort, raw []byte) int {
			if len(raw) < headerSize {
				return 1
			}
			mu.Lock()
			defer mu.Unlock()
			switch raw[5] {
			case kindProbe:
				probes = append(probes, bytes.Clone(raw))
			case kindConfirm:
				if len(confirms) == 0 {
					first = time.Now()
				}
				confirms = append(confirms, bytes.Clone(raw))
			case kindReady:
				ready++
				if ready == 1 {
					return 0
				}
			case kindRecord:
				records++
			}
			return 1
		})
		discovery := pinBegin(t, b, goal, attest.PublicIdentity{})
		live, q, err := d.connect(t.Context(), discovery)
		a.ErrorIs(err, engine.ErrApprovalRequired)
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
		fresh, err := b.Approve(q, id)
		a.NoError(err)
		live = pinOpen(t, d, fresh)
		synctest.Wait()
		func() {
			mu.Lock()
			defer mu.Unlock()
			a.Len(probes, 2)
			a.NotEqual(probes[0][6:headerSize], probes[1][6:headerSize])
			a.NotEqual(probes[0][headerSize:], probes[1][headerSize:])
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
		got, err := live.serviceID()
		a.NoError(err)
		a.Equal(want, got)
		a.Equal(want, live.records.ch.binding.service)
		_, _, err = d.connect(t.Context(), discovery)
		a.ErrorIs(err, errFlight)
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
		again := pinOpen(t, d, pinBegin(t, b, goal, attest.PublicIdentity{}))
		a.NotEqual(live.channel.Attempt, again.channel.Attempt)
		a.NotEqual(live.channel.Channel, again.channel.Channel)
		a.NoError(d.endpoint.Close())
		<-again.done
		a.Nil(again.records.ch.keys)
	})
}

func TestPinnedWireRejection(t *testing.T) {
	for _, tc := range []struct {
		name    string
		offset  int
		confirm int32
		want    error
	}{
		{"first proof", proofAt, 0, errProof},
		{"second proof", proofAt + 64, 0, errProof},
		{"finished", finishedAt, 0, errFinished},
		{"ready", -1, 1, errReady},
		{"other deployment", -1, 0, engine.ErrServiceTrust},
		{"cancel at confirm", -1, 1, context.Canceled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := require.New(t)
			b := pinPort(t)
			n := udptest.New()
			s := serve(t, testSocket(t, n, serverAddr))
			goal := pinTarget(t, s.local, engine.Dial)
			d := pinEndpoint(t, testSocket(t, n, clientAddr), s.local, goal.Role)
			id := s.signer.Identity()
			if tc.name == "other deployment" {
				id = otherDeployment(t).Identity()
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			setup, err := b.Begin(ctx, goal, id)
			a.NoError(err)
			var confirms, records atomic.Int32
			n.SetFilter(func(from, to netip.AddrPort, raw []byte) int {
				packet, err := parse(raw)
				if err != nil {
					return 1
				}
				switch packet.kind {
				case kindServer:
					if tc.offset >= 0 && int(raw[serverOffset-4]) == tc.offset/split {
						raw[serverOffset+tc.offset%split] ^= 1
					}
				case kindReady:
					if tc.name == "ready" {
						raw[len(raw)-1] ^= 1
					}
				case kindConfirm:
					confirms.Add(1)
					if tc.name == "cancel at confirm" {
						cancel()
					}
				case kindRecord:
					records.Add(1)
				}
				return 1
			})
			live, q, err := d.connect(t.Context(), setup)
			a.ErrorIs(err, tc.want)
			a.Nil(live)
			a.Zero(q)
			a.Equal(tc.confirm, confirms.Load())
			a.Zero(records.Load())
			_, _, err = d.connect(t.Context(), setup)
			a.ErrorIs(err, errFlight)
			goal.Automatic = true
			_, err = b.Begin(t.Context(), goal, id)
			a.ErrorIs(err, engine.ErrServiceTrust)
		})
	}
}

func TestPinnedReplacement(t *testing.T) {
	a := require.New(t)
	b := pinPort(t)
	n := udptest.New()
	s := serve(t, testSocket(t, n, serverAddr))
	fresh := otherDeployment(t)
	alternate := netip.MustParseAddrPort("198.51.100.2:3001")
	serveAs(t, testSocket(t, n, alternate), fresh.Broker())
	goal := pinTarget(t, s.local, engine.Listen)
	d := pinEndpoint(t, testSocket(t, n, clientAddr), s.local, goal.Role)
	old := pinOpen(t, d, pinBegin(t, b, goal, s.signer.Identity()))
	replace := pinTarget(t, alternate, engine.Listen)
	next := pinEndpoint(t, testSocket(t, n, otherAddr), alternate, replace.Role)
	// A valid proof for a different identity is never an implicit
	// request to change the selected installation.
	out, q, err := next.connect(t.Context(), pinBegin(t, b, replace, attest.PublicIdentity{}))
	a.ErrorIs(err, engine.ErrServiceTrust)
	a.Nil(out)
	a.Zero(q)
	q, err = b.Replace(t.Context(), replace, fresh.Identity())
	a.NoError(err)
	setup, err := b.Approve(q, fresh.Identity())
	a.NoError(err)
	_, err = old.serviceID()
	a.NoError(err)
	current := pinOpen(t, next, setup)
	<-old.done
	a.Nil(old.records.ch.keys)
	_, err = old.serviceID()
	a.ErrorIs(err, errClosed)
	a.Equal(fresh.Identity(), current.channel.Identity)
	_, err = b.Begin(t.Context(), goal, s.signer.Identity())
	a.ErrorIs(err, engine.ErrServiceTrust)
	// Retiring the service must not take an independent peer
	// transport down on either UDP socket.
	for _, driver := range []*pinDriver{d, next} {
		payload := []byte("unrelated peer path")
		n.Inject(netip.MustParseAddrPort("192.0.2.7:6001"), driver.endpoint.route.local, payload)
		pc := driver.endpoint.PacketConn()
		a.NoError(pc.SetReadDeadline(time.Now().Add(time.Second)))
		received(t, pc, netip.MustParseAddrPort("192.0.2.7:6001"), payload)
	}
	old.close()
	_, err = current.serviceID()
	a.NoError(err)
}

// The first socket releases Confirm, but the second wins the local
// decision. Its stale Ready cannot install keys on the next attempt.
func TestPinnedStaleReady(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		b := pinPort(t)
		n := udptest.New()
		s := serve(t, testSocket(t, n, serverAddr))
		id := s.signer.Identity()
		goal := pinTarget(t, s.local, engine.Listen)
		left := pinEndpoint(t, testSocket(t, n, clientAddr), s.local, goal.Role)
		right := pinEndpoint(t, testSocket(t, n, otherAddr), s.local, goal.Role)
		held := make(chan []byte, 1)
		n.SetFilter(func(from, to netip.AddrPort, raw []byte) int {
			if to == clientAddr && raw[5] == kindReady {
				select {
				case held <- bytes.Clone(raw):
				default:
				}
				return 0
			}
			return 1
		})
		first := pinBegin(t, b, goal, id)
		second := pinBegin(t, b, goal, id)
		result := make(chan error, 1)
		go func() {
			live, _, err := left.connect(t.Context(), first)
			if live != nil {
				live.close()
			}
			result <- err
		}()
		stale := <-held
		synctest.Wait()
		win := pinOpen(t, right, second)
		a.ErrorIs(<-result, context.Canceled)
		n.SetFilter(nil)
		n.Inject(s.local, clientAddr, stale)
		_, _, err := left.connect(t.Context(), first)
		a.ErrorIs(err, engine.ErrRequest)
		next := pinOpen(t, left, pinBegin(t, b, goal, attest.PublicIdentity{}))
		a.NotEqual(next.channel.Attempt, [16]byte(stale[6:headerSize]))
		a.NotEqual(next.channel.Channel, [16]byte(stale[headerSize:38]))
		a.NotEqual(next.channel.Attempt, win.channel.Attempt)
		a.NotEqual(next.channel.Channel, win.channel.Channel)
		_, err = win.serviceID()
		a.NoError(err)
	})
}

func TestPinnedEndpointBinding(t *testing.T) {
	b := pinPort(t)
	n := udptest.New()
	s := serve(t, testSocket(t, n, serverAddr))
	d := pinEndpoint(t, testSocket(t, n, clientAddr), s.local, engine.Listen)
	var attempts atomic.Int32
	n.SetFilter(func(from, to netip.AddrPort, _ []byte) int {
		attempts.Add(1)
		return 1
	})
	a := require.New(t)
	for _, goal := range []engine.BrokerTarget{
		pinTarget(t, s.local, engine.Dial),
		pinTarget(t, otherAddr, engine.Listen),
	} {
		setup := pinBegin(t, b, goal, s.signer.Identity())
		_, _, err := d.connect(t.Context(), setup)
		a.ErrorIs(err, engine.ErrServiceTrust)
	}
	goal := pinTarget(t, s.local, d.role)
	setup := pinBegin(t, b, goal, s.signer.Identity())
	a.NoError(d.endpoint.Close())
	_, _, err := d.connect(t.Context(), setup)
	a.ErrorIs(err, engine.ErrServiceTrust)
	a.Zero(attempts.Load())
}
