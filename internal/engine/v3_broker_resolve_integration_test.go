//go:build kamune_v3_integration

package engine

import (
	"context"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/serviceaddr"
	"github.com/kamune-org/kamune/pkg/attest"
)

func TestV3BrokerFrozenDestination(t *testing.T) {
	a := require.New(t)
	b := portV3(t)
	target, path := brokerTestPath(t)
	id := syntheticV3Peer(t, 71)
	begin := func() V3TestBrokerSetup {
		x, err := b.Begin(t.Context(), target, id)
		a.NoError(err)
		t.Cleanup(x.Cancel)
		return x
	}
	numeric := begin()
	ip, err := numeric.resolve(nil)
	a.NoError(err)
	a.Equal(path.Remote, ip)
	numeric.Cancel()
	target.Address, err = serviceaddr.Parse("udp://broker.example:9000", serviceaddr.Broker, serviceaddr.Manual)
	a.NoError(err)
	unknown, err := b.Begin(t.Context(), target, attest.PublicIdentity{})
	a.NoError(err)
	_, err = unknown.resolve(nil)
	a.ErrorIs(err, ErrV3Request)
	unknown.Cancel()
	x := begin()
	_, err = x.Claim(path, make(chan struct{}))
	a.ErrorIs(err, ErrV3ServiceTrust)
	lookup := func(ctx context.Context, network, name string) ([]netip.Addr, error) {
		_, ok := ctx.Deadline()
		a.True(ok)
		a.Equal("ip4", network)
		a.Equal("broker.example", name)
		return []netip.Addr{path.Remote.Addr()}, nil
	}
	y := begin()
	_, err = y.resolve(func(context.Context, string, string) ([]netip.Addr, error) {
		y.Cancel()
		return []netip.Addr{path.Remote.Addr()}, nil
	})
	a.Error(err)
	failed := begin()
	_, err = failed.resolve(func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.IPv6Loopback()}, nil
	})
	a.ErrorIs(err, ErrV3BrokerAddress)
	_, err = failed.resolve(lookup)
	a.ErrorIs(err, ErrV3Request)
	z := begin()
	copyOf := z
	ip, err = z.resolve(lookup)
	a.NoError(err)
	a.Equal(path.Remote, ip)
	ip, err = copyOf.resolve(nil)
	a.NoError(err)
	a.Equal(path.Remote, ip)
	wrong := path
	wrong.Remote = netip.MustParseAddrPort("192.0.2.8:9000")
	_, err = copyOf.Claim(wrong, make(chan struct{}))
	a.ErrorIs(err, ErrV3ServiceTrust)
	fresh := begin()
	_, err = fresh.resolve(lookup)
	a.NoError(err)
	c, ch := brokerTestProof(t, fresh, path, make(chan struct{}), id)
	g, err := c.Ready(ch)
	a.NoError(err)
	defer g.Close()
	_, _, err = g.Activate(t.Context(), ch)
	a.NoError(err)
	alias, _ := brokerTestPath(t)
	for _, tt := range []V3TestBrokerTarget{target, alias} {
		view, err := b.store.servicePin(t.Context(), tt.Installation, tt.Address.Key())
		a.NoError(err)
		a.Equal(tt == target, view.Associated())
	}
}
