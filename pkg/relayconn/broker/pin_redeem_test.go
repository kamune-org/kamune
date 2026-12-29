//go:build kamune_v3_integration

package broker

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"net/netip"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/invitation"
	"github.com/kamune-org/kamune/internal/udppath/udptest"
	"github.com/kamune-org/kamune/pkg/attest"
)

type inviting struct {
	redacted
	*pinned
	local   engine.V3Owner
	service *serviceDriver
	n       *udptest.Net
}

func invitationOwner(t testing.TB, n *udptest.Net, s *serviceDriver) inviting {
	t.Helper()
	a := require.New(t)
	owner, err := engine.V3TestMemory()
	a.NoError(err)
	t.Cleanup(func() { a.NoError(owner.Close()) })
	return invitationFor(t, n, s, owner)
}

func invitationFor(t testing.TB, n *udptest.Net, s *serviceDriver, owner engine.V3Owner) inviting {
	t.Helper()
	goal := pinTarget(t, s.local, engine.V3Listen)
	d := pinEndpoint(t, testSocket(t, n, clientAddr), s.local, goal.Role)
	l := pinOpen(t, d, pinBegin(t, owner.Brokers, goal, s.signer.Identity()))
	return inviting{pinned: l, local: owner, service: s, n: n}
}

func invitingListener(t testing.TB) inviting {
	t.Helper()
	n := udptest.New()
	return invitationOwner(t, n, serve(t, testSocket(t, n, serverAddr)))
}

func (l inviting) create(t testing.TB, lifetime time.Duration) (*registrationHandle, string) {
	t.Helper()
	a := require.New(t)
	h, err := l.invite(t.Context(), uint64(time.Now().Add(lifetime).Unix()))
	a.NoError(err)
	before, _, err := l.share(h)
	a.ErrorIs(err, errLease)
	a.Empty(before)
	accepted := l.next(t, h, opRegistered)
	text, expiry, err := l.share(h)
	a.NoError(err)
	a.NotEmpty(text)
	a.Equal(accepted.response.expiry, expiry)
	return h, text
}

func (l inviting) join(t testing.TB, text string, peer attest.PublicIdentity) (*pinned, *registrationHandle) {
	t.Helper()
	remote := l.service.local
	goal := pinTarget(t, remote, engine.V3Dial)
	d := pinEndpoint(t, testSocket(t, l.n, otherAddr), remote, goal.Role)
	p, h, err := d.redeem(t.Context(), pinPort(t), goal, l.service.signer.Identity(), peer, text)
	require.New(t).NoError(err)
	t.Cleanup(p.close)
	return p, h
}

// Inspect the intentionally shared copy and the service's decoded
// Register independently. No raw ticket is an input to the adapter.
func (l inviting) checkRegister(t testing.TB, h *registrationHandle, text string) {
	t.Helper()
	a := require.New(t)
	data, err := base64.RawURLEncoding.Strict().DecodeString(strings.TrimPrefix(text, "kamune://invite/"))
	a.NoError(err)
	defer clear(data)
	a.GreaterOrEqual(len(data), 102)
	n := int(binary.BigEndian.Uint16(data[3:5]))
	a.Len(data, n+101)
	ticket := data[5+n+16 : 5+n+48]
	inviter := data[5+n+48 : 5+n+80]
	peer, err := l.local.Key.Identity().PeerFingerprint()
	a.NoError(err)
	a.True(bytes.Equal(inviter, peer[:]))
	op := l.owner.live[h.create].change.reg.assoc.register
	r := l.service.registry
	r.mu.Lock()
	slot := r.waiting[op.rid]
	var seen operation
	if slot != nil {
		seen = slot.serial.origin
	}
	r.mu.Unlock()
	a.NotNil(slot)
	a.True(seen == op)
	body, err := seen.encode(c2S, useOnce)
	a.NoError(err)
	defer clear(body)
	a.Len(body, 75)
	a.True(bytes.Equal(body[operationPrefix:operationPrefix+32], op.rid.value[:]))
	a.False(bytes.Contains(body, ticket))
	a.False(bytes.Contains(body, inviter))
	a.Zero(seen.instance)
}

func TestPinnedInvitation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		l := invitingListener(t)
		h, text := l.create(t, 24*time.Hour)
		l.checkRegister(t, h, text)
		original := l.owner.live[h.create].change.reg
		offer := original.offer.(*pinOffer)
		accepted := original.assoc
		a.Equal(uint64(l.channel.First.Unix()+3600), accepted.expiry)
		a.Equal(time.Minute, time.Until(original.lease))
		copyOfHandle := *h
		_, _, err := l.share(&copyOfHandle)
		a.ErrorIs(err, errAssociation)
		time.Sleep(time.Until(original.renew))
		l.sendDue(t)
		renewal := l.next(t, h, opRegistered)
		a.Equal(accepted.instance, renewal.response.instance)
		again, end, err := l.share(h)
		a.NoError(err)
		a.True(text == again)
		a.Equal(accepted.expiry, end)
		peer := l.local.Key.Identity()
		d, dh := l.join(t, again, peer)
		right := d.next(t, dh, opMatched)
		left := l.next(t, h, opMatched)
		a.Equal(right.response.match, left.response.match)
		a.Equal(accepted.instance, right.response.instance)
		a.Equal(accepted.expiry, left.response.expiry)
		a.Zero(left.delivery.inviter)
		a.True(right.delivery.inviter.present)
		fp, err := peer.PeerFingerprint()
		a.NoError(err)
		a.Equal(fp, right.delivery.inviter.digest)
		a.Equal(peer, right.delivery.inviter.expected)
		a.Zero(offer.link)
		a.Zero(original.assoc.register.rid)
		_, _, err = l.share(h)
		a.ErrorIs(err, errAssociation)
		a.NoError(d.ack(t.Context(), right.ack))
		a.NoError(l.ack(t.Context(), left.ack))
		a.NoError(<-dh.settled)
		a.NoError(<-h.settled)
		synctest.Wait()
		a.Equal(1, l.service.counts().matches)
		a.Zero(l.service.counts().waiting)
	})
}

func TestPinnedInvitationPreflight(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		l := invitingListener(t)
		h, text := l.create(t, 10*time.Second)
		goal := pinTarget(t, serverAddr, engine.V3Dial)
		d := pinEndpoint(t, testSocket(t, l.n, otherAddr), serverAddr, goal.Role)
		var packets int
		l.n.SetFilter(func(from, _ netip.AddrPort, _ []byte) int {
			if from == otherAddr {
				packets++
			}
			return 1
		})
		b := pinPort(t)
		empty, dep := attest.PublicIdentity{}, l.service.signer.Identity()
		for _, bad := range []struct {
			owner         engine.V3Brokers
			service, peer attest.PublicIdentity
			text          string
		}{
			{b, dep, empty, text + "="},
			{l.local.Brokers, dep, empty, text},
			{b, empty, empty, text},
			{b, otherDeployment(t).Identity(), empty, text},
			{b, dep, dep, text},
		} {
			p, handle, err := d.redeem(t.Context(), bad.owner, goal, bad.service, bad.peer, bad.text)
			a.Error(err)
			a.Nil(p)
			a.Nil(handle)
		}
		time.Sleep(10 * time.Second)
		_, _, err := d.redeem(t.Context(), b, goal, dep, empty, text)
		a.ErrorIs(err, invitation.ErrExpired)
		a.Zero(packets)
		_, _, err = l.share(h)
		a.ErrorIs(err, invitation.ErrExpired)
		a.ErrorIs(<-h.settled, errUncertain)
		a.Empty(l.owner.live)
	})
}

func TestPinnedInvitationCompetingDials(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		l := invitingListener(t)
		h, text := l.create(t, time.Minute)
		goal := pinTarget(t, serverAddr, engine.V3Dial)
		type result struct {
			p   *pinned
			h   *registrationHandle
			err error
		}
		done := make(chan result, 2)
		start := make(chan struct{})
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		for i := range 2 {
			addr := netip.AddrPortFrom(otherAddr.Addr(), otherAddr.Port()+uint16(i))
			d := pinEndpoint(t, testSocket(t, l.n, addr), serverAddr, goal.Role)
			b := pinPort(t)
			go func() {
				<-start
				p, h, err := d.redeem(ctx, b, goal, l.service.signer.Identity(), attest.PublicIdentity{}, text)
				done <- result{p, h, err}
			}()
		}
		close(start)
		winner := l.next(t, h, opMatched)
		a.NoError(l.ack(ctx, winner.ack))
		var wins int
		for gc := range 2 {
			r := <-done
			a.NoError(r.err)
			t.Cleanup(r.p.close)
			ev, err := r.p.read(ctx)
			a.NoError(err)
			a.Same(r.h, ev.handle)
			switch ev.response.kind {
			case opMatched:
				wins++
				a.Equal(winner.response.match, ev.response.match)
				a.Equal(winner.response.peer, r.p.channel.Observed)
				a.True(ev.delivery.inviter.present)
				a.Zero(ev.delivery.inviter.expected)
				a.NoError(r.p.ack(ctx, ev.ack))
				a.NoError(<-r.h.settled)
			case opRefused:
				a.EqualValues(unavailable, ev.response.reason)
				a.Zero(ev.delivery)
				a.Nil(ev.ack)
				a.ErrorIs(<-r.h.settled, errDenied)
			default:
				t.Fatalf("unexpected response on redemption %d", gc)
			}
		}
		a.Equal(1, wins)
		a.Equal(1, l.service.counts().matches)
		a.Zero(l.service.counts().waiting)
	})
}

func TestPinnedInvitationDelayedMatch(t *testing.T) {
	for _, what := range []string{"lease", "invitation", "cancel", "withdraw", "channel"} {
		t.Run(what, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := require.New(t)
				l := invitingListener(t)
				lifetime := 5 * time.Minute
				if what == "invitation" {
					lifetime = 20 * time.Second
				}
				h, text := l.create(t, lifetime)
				r := l.owner.live[h.create].change.reg
				ticket := r.offer.(*pinOffer)
				if what == "channel" {
					l.close()
					a.Zero(ticket.link)
					a.ErrorIs(<-h.settled, errUncertain)
					return
				}
				if what == "withdraw" {
					a.NoError(l.owner.cancel(h))
					a.Zero(ticket.link)
					_, _, err := l.share(h)
					a.ErrorIs(err, errAssociation)
					l.sendDue(t)
					l.next(t, h, opWithdrawn)
					a.NoError(<-h.settled)
					d, dh := l.join(t, text, attest.PublicIdentity{})
					refusal := d.next(t, dh, opRefused)
					a.EqualValues(unavailable, refusal.response.reason)
					return
				}
				var delayed []byte
				l.n.SetFilter(func(_, to netip.AddrPort, raw []byte) int {
					if to == clientAddr && raw[5] == kindRecord {
						if delayed == nil {
							delayed = bytes.Clone(raw)
						}
						return 0
					}
					return 1
				})
				d, dh := l.join(t, text, attest.PublicIdentity{})
				right := d.next(t, dh, opMatched)
				a.NoError(d.ack(t.Context(), right.ack))
				synctest.Wait()
				a.NotEmpty(delayed)
				if what == "cancel" {
					a.NoError(l.owner.cancel(h))
				} else {
					time.Sleep(time.Until(r.lease))
				}
				_, _, err := l.share(h)
				a.Error(err)
				a.Zero(ticket.link)
				synctest.Wait()
				l.n.SetFilter(nil)
				l.n.Inject(serverAddr, clientAddr, delayed)
				ev, err := l.read(t.Context())
				a.NoError(err)
				a.NotNil(ev.ack)
				a.NoError(l.ack(t.Context(), ev.ack))
				if what == "lease" {
					a.Same(h, ev.handle)
					a.Equal(right.response.match, ev.response.match)
					a.NoError(<-h.settled)
				} else {
					a.Nil(ev.handle)
					a.Zero(ev.delivery)
					a.Zero(ev.response)
					a.ErrorIs(<-h.settled, errUncertain)
				}
			})
		})
	}
}

func TestPinnedInvitationOrigins(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		time.Sleep(950 * time.Millisecond)
		n := udptest.New()
		service := serve(t, testSocket(t, n, serverAddr))
		first := true
		n.SetFilter(func(_, _ netip.AddrPort, raw []byte) int {
			if raw[5] == kindConfirm && first {
				first = false
				return 0
			}
			return 1
		})
		l := invitationOwner(t, n, service)
		a.Greater(time.Now().Unix(), l.channel.First.Unix())
		_, err := l.invite(t.Context(), uint64(time.Now().Unix()+86401))
		a.ErrorIs(err, invitation.ErrLifetime)
		a.Zero(l.owner.c.tx.records)
		h, text := l.create(t, 24*time.Hour)
		_, expiry, err := l.share(h)
		a.NoError(err)
		a.Equal(uint64(l.channel.First.Unix()+3600), expiry)
		service.registry.mu.Lock()
		service.registry.limits.lease.invitation = 75 * time.Second
		service.registry.mu.Unlock()
		second, other := l.create(t, 24*time.Hour)
		a.False(text == other)
		_, shorter, err := l.share(second)
		a.NoError(err)
		a.Equal(uint64(time.Now().Unix()+75), shorter)
		a.NotEqual(l.owner.live[h.create].change.reg.assoc.register.rid, l.owner.live[second.create].change.reg.assoc.register.rid)
	})
}

func TestPinnedInvitationLoss(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		l := invitingListener(t)
		var original []byte
		l.n.SetFilter(func(_, to netip.AddrPort, raw []byte) int {
			if to == clientAddr && raw[5] == kindRecord && original == nil {
				original = bytes.Clone(raw)
				return 0
			}
			return 1
		})
		first := time.Now()
		h, err := l.invite(t.Context(), uint64(first.Unix()+600))
		a.NoError(err)
		synctest.Wait()
		a.NotEmpty(original)
		m := l.owner.live[h.create].change
		time.Sleep(time.Until(m.retryAt))
		l.sendDue(t)
		grant := l.next(t, h, opRegistered)
		a.Equal(first.Add(time.Minute), m.reg.lease)
		a.EqualValues(1, grant.response.number)
		text, _, err := l.share(h)
		a.NoError(err)
		a.Equal(1, l.service.counts().history)
		l.n.SetFilter(func(_, to netip.AddrPort, raw []byte) int {
			if to == otherAddr && raw[5] == kindRecord {
				return 0
			}
			return 1
		})
		d, dh := l.join(t, text, attest.PublicIdentity{})
		win := l.next(t, h, opMatched)
		a.NoError(l.ack(t.Context(), win.ack))
		synctest.Wait()
		l.n.SetFilter(nil)
		l.n.Inject(serverAddr, clientAddr, original)
		_, err = l.read(t.Context())
		a.ErrorIs(err, errAssociation)
		_, _, err = l.share(h)
		a.ErrorIs(err, errAssociation)
		pending := d.owner.live[dh.create].change
		time.Sleep(time.Until(pending.retryAt))
		d.sendDue(t)
		got := d.next(t, dh, opMatched)
		a.Equal(win.response.match, got.response.match)
		a.True(got.delivery.inviter.present)
		synctest.Wait()
		// Either a service notice or the request retry can win.
		// The second outcome can only authorize an acknowledgment.
		time.Sleep(time.Second)
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		repeated, err := d.read(ctx)
		a.NoError(err)
		a.NotNil(repeated.ack)
		a.Nil(repeated.handle)
		a.Zero(repeated.delivery)
		a.ErrorIs(d.ack(ctx, got.ack), errAssociation)
		a.NoError(d.ack(ctx, repeated.ack))
		a.Equal(1, l.service.counts().matches)
		a.Equal(2, l.service.counts().history)
	})
}

func TestPinnedInvitationWriterLoss(t *testing.T) {
	for _, what := range []string{"cancel", "replacement", "failed write"} {
		t.Run(what, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := require.New(t)
				n := udptest.New()
				s := serve(t, testSocket(t, n, serverAddr))
				local := pinPort(t)
				goal := pinTarget(t, s.local, engine.V3Listen)
				pc := &earlyReply{PacketConn: testSocket(t, n, clientAddr)}
				driver := pinEndpoint(t, pc, s.local, goal.Role)
				p := pinOpen(t, driver, pinBegin(t, local, goal, s.signer.Identity()))
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				if what == "failed write" {
					pc.release = make(chan error, 1)
					pc.release <- context.DeadlineExceeded
				} else {
					a.NoError(driver.endpoint.acquire(t.Context(), true, time.Time{}))
				}
				auth := p.owner.c.binding.authority.(*pinAuthority)
				order, err := auth.auth.Issue(p.channel, p.owner.service, uint64(time.Now().Unix()+600))
				a.NoError(err)
				defer order.Close()
				var h *registrationHandle
				result := make(chan error, 1)
				go func() {
					var err error
					h, err = p.consume(ctx, order)
					result <- err
				}()
				synctest.Wait()
				switch what {
				case "cancel":
					cancel()
				case "replacement":
					fresh := otherDeployment(t)
					alt := netip.MustParseAddrPort("198.51.100.2:3001")
					serveAs(t, testSocket(t, n, alt), fresh.Broker())
					replace := pinTarget(t, alt, engine.V3Listen)
					q, err := local.Replace(t.Context(), replace, fresh.Identity())
					a.NoError(err)
					setup, err := local.Approve(q, fresh.Identity())
					a.NoError(err)
					next := pinEndpoint(t, testSocket(t, n, otherAddr), alt, replace.Role)
					pinOpen(t, next, setup)
				}
				err = <-result
				a.Nil(h)
				a.Empty(p.owner.live)
				_, used := p.consume(t.Context(), order)
				a.Error(used)
				if what == "failed write" {
					a.ErrorIs(err, errUncertain)
					a.Equal(1, s.counts().waiting)
					ev, err := p.read(t.Context())
					a.ErrorIs(err, errAssociation)
					a.Zero(ev)
					return
				}
				a.ErrorIs(err, context.Canceled)
				driver.endpoint.release()
				a.Zero(p.owner.c.tx.records)
				a.Zero(s.counts().waiting)
			})
		})
	}
}

// A complete listener set. Measure the share and local import checks
// separately from service authentication, network and registration.
func BenchmarkPinnedInvitationLink(b *testing.B) {
	l := invitingListener(b)
	var h *registrationHandle
	for range handleLimit {
		h, _ = l.create(b, 10*time.Minute)
	}
	require.New(b).Len(l.owner.live, handleLimit)
	b.ReportAllocs()
	for b.Loop() {
		text, _, err := l.share(h)
		if err != nil {
			b.Fatal(err)
		}
		link, err := invitation.V3TestParseBroker(text, time.Now())
		if err != nil {
			b.Fatal(err)
		}
		_, err = link.Destination(time.Now())
		link.Discard()
		if err != nil {
			b.Fatal(err)
		}
	}
}
