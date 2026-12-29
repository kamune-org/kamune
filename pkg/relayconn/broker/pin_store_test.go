//go:build kamune_v3_integration && (darwin || linux || windows)

package broker

import (
	"context"
	"encoding/base32"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/serviceaddr"
	"github.com/kamune-org/kamune/internal/servicepin"
	"github.com/kamune-org/kamune/internal/udppath/udptest"
	"github.com/kamune-org/kamune/pkg/attest"
)

func TestPinnedSealedUDP(t *testing.T) {
	a := require.New(t)
	path := filepath.Join(t.TempDir(), "broker-client")
	pass := []byte("test")
	a.NoError(engine.V3TestCreate(path, pass))
	o, err := engine.V3TestReopen(path, pass)
	a.NoError(err)
	t.Cleanup(func() { a.NoError(o.Close()) })
	b := o.Brokers
	s := serve(t, loopback(t))
	goal := pinTarget(t, s.local, engine.V3Listen)
	fp, err := s.signer.Identity().DeploymentFingerprint()
	a.NoError(err)
	digest := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(fp[:])
	goal.Address, err = serviceaddr.Parse(goal.Address.Key().String()+"?dp=d1-"+strings.ToLower(digest), serviceaddr.Broker, serviceaddr.Imported)
	a.NoError(err)
	d := pinEndpoint(t, loopback(t), s.local, goal.Role)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	discovery, err := b.Begin(ctx, goal, attest.PublicIdentity{})
	a.NoError(err)
	_, q, err := d.connect(t.Context(), discovery)
	a.ErrorIs(err, engine.ErrV3ApprovalRequired)
	a.Equal(s.signer.Identity(), q.Candidate())
	retry, err := b.Approve(q, q.Candidate())
	a.NoError(err)
	live := pinOpen(t, d, retry)
	cancel()
	_, err = live.serviceID()
	a.NoError(err)
	a.NoError(o.Close())
	<-live.done
	a.Nil(live.records.ch.keys)
	_, err = live.serviceID()
	a.ErrorIs(err, errClosed)
	next, err := engine.V3TestReopen(path, pass)
	a.NoError(err)
	defer func() { a.NoError(next.Close()) }()
	_, err = next.Brokers.Approve(q, q.Candidate())
	a.ErrorIs(err, engine.ErrV3Owner)
	goal.Automatic = true
	fresh := pinOpen(t, d, pinBegin(t, next.Brokers, goal, attest.PublicIdentity{}))
	a.NotEqual(live.channel.Attempt, fresh.channel.Attempt)
	a.NotEqual(live.channel.Channel, fresh.channel.Channel)
	a.Equal(s.signer.Identity(), fresh.channel.Identity)
	// The pin also constrains a new deployment at an unbound key.
	// An explicit replacement commits this endpoint and pin together.
	replacement := otherDeployment(t)
	second := serveAs(t, loopback(t), replacement.Broker())
	selected := pinTarget(t, second.local, engine.V3Dial)
	proposal, err := next.Brokers.Replace(t.Context(), selected, replacement.Identity())
	a.NoError(err)
	ticket, err := next.Brokers.Approve(proposal, replacement.Identity())
	a.NoError(err)
	driver := pinEndpoint(t, loopback(t), second.local, selected.Role)
	adopted := pinOpen(t, driver, ticket)
	<-fresh.done
	a.Nil(fresh.records.ch.keys)
	a.Equal(replacement.Identity(), adopted.channel.Identity)
	a.NoError(next.Close())
	<-adopted.done

	last, err := engine.V3TestReopen(path, pass)
	a.NoError(err)
	defer func() { a.NoError(last.Close()) }()
	_, err = last.Brokers.Begin(t.Context(), goal, attest.PublicIdentity{})
	a.ErrorIs(err, engine.ErrV3ServiceTrust)
	conflict := selected
	conflict.Installation[0]++
	_, err = last.Brokers.Begin(t.Context(), conflict, replacement.Identity())
	a.ErrorIs(err, servicepin.ErrChanged)
	selected.Automatic = true
	dial := pinEndpoint(t, loopback(t), second.local, selected.Role)
	final := pinOpen(t, dial, pinBegin(t, last.Brokers, selected, attest.PublicIdentity{}))
	a.Equal(replacement.Identity(), final.channel.Identity)
	a.NotEqual(adopted.channel.Socket, final.channel.Socket)
}

// Both sides, including the fresh exchange, all store rechecks,
// transfer and client grant retirement. Exclude fixture setup,
// initial enrollment, socket allocation and database reopening.
func BenchmarkPinnedSetup(b *testing.B) {
	for _, name := range []string{"memory", "sealed"} {
		b.Run(name, func(b *testing.B) {
			a := require.New(b)
			var pins engine.V3Brokers
			if name == "memory" {
				pins = pinPort(b)
			} else {
				path := filepath.Join(b.TempDir(), "client")
				pass := []byte("test")
				a.NoError(engine.V3TestCreate(path, pass))
				o, err := engine.V3TestReopen(path, pass)
				a.NoError(err)
				b.Cleanup(func() { a.NoError(o.Close()) })
				pins = o.Brokers
			}
			n := udptest.New()
			s := serve(b, testSocket(b, n, serverAddr))
			goal := pinTarget(b, s.local, engine.V3Listen)
			prime := pinEndpoint(b, testSocket(b, n, clientAddr), s.local, goal.Role)
			pinOpen(b, prime, pinBegin(b, pins, goal, s.signer.Identity())).close()
			var i int
			b.ReportAllocs()
			for b.Loop() {
				b.StopTimer()
				// Leave ample room under every source and service cap.
				if i > 0 && i%128 == 0 {
					s.shutdown()
					s = serve(b, testSocket(b, n, serverAddr))
				}
				pc := testSocket(b, n, source((i%128)*256+1))
				e, err := openEndpoint(pc, s.local, pause)
				a.NoError(err)
				driver := pinDriver{endpoint: e, role: goal.Role, policy: prime.policy}
				i++
				b.StartTimer()
				setup, err := pins.Begin(b.Context(), goal, attest.PublicIdentity{})
				if err != nil {
					b.Fatal(err)
				}
				live, _, err := driver.connect(b.Context(), setup)
				if err != nil {
					b.Fatal(err)
				}
				live.close()
				b.StopTimer()
				a.NoError(e.Close())
				b.StartTimer()
			}
		})
	}
}
