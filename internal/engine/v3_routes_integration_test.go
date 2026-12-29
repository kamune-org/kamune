//go:build kamune_v3_integration && (darwin || linux || windows)

package engine

import (
	"bytes"
	"encoding/json/v2"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/peerstate"
	"github.com/kamune-org/kamune/internal/serviceaddr"
)

func TestV3SavedRoute(t *testing.T) {
	a := require.New(t)
	store, path, pass := testV3Writer(t)
	o, err := v3TestOwner(store, nil)
	a.NoError(err)
	a.NoError(o.Ledger.EnableClient(2))
	p := pairForBrokerV3(t, o)
	const role = serviceaddr.Broker
	e := V3TestEndpoint{Address: p.target.Address, Installation: p.target.Installation, AllowPrivatePeers: true}
	_, err = p.Ledger.Rendezvous(serviceaddr.Relay, &e)
	a.ErrorIs(err, ErrV3ServiceTrust)
	for _, address := range []string{"udp://192.0.2.1:9001", e.Address.String() + "?dp=d1-" + strings.Repeat("a", 52)} {
		bad := e
		bad.Address, err = serviceaddr.Parse(address, role, serviceaddr.Manual)
		a.NoError(err)
		_, err = p.Ledger.Rendezvous(role, &bad)
		a.ErrorIs(err, ErrV3ServiceTrust)
	}
	before, err := p.Ledger.Rendezvous(role, &e)
	a.NoError(err)
	a.True(before.Pin == p.pin)
	a.NoError(p.Close())
	raw, err := os.ReadFile(testV3File(path))
	a.NoError(err)
	a.False(bytes.Contains(raw, []byte(e.Address.String())))
	for _, app := range []uint8{3, 2} {
		fresh, err := V3TestReopen(path, pass)
		a.NoError(err)
		a.NoError(fresh.Ledger.EnableClient(app))
		r := pairForBrokerV3(t, fresh)
		got, err := r.Ledger.Rendezvous(role, nil)
		a.NoError(err)
		if app == 3 {
			a.Zero(got.Pin.Number)
			a.NoError(r.Close())
			continue
		}
		a.True(got.Endpoint == e && got.Pin == r.pin)
		r.target.Role, r.target.Automatic = V3TestDial, true
		pref, err := r.Ledger.SelectBrokerDial(t.Context(), r.Brokers, r.pin, r.target)
		a.NoError(err)
		a.True(got.Broker(pref))
		a.False(before.Broker(pref))
		a.NoError(r.edit(func(v *peerstate.Relationship) error {
			if err := v.Revoke(v.PairRevision); err != nil {
				return err
			}
			return v.Install(v.PairRevision, peerstate.Generation{}, peerstate.Generation{7}, bytes.Repeat([]byte{7}, 64))
		}))
		_, err = r.Ledger.Rendezvous(role, nil)
		a.ErrorIs(err, peerstate.ErrStale)
		_, err = r.Ledger.Rendezvous(role, &V3TestEndpoint{})
		a.NoError(err)
		got, err = r.Ledger.Rendezvous(role, nil)
		a.NoError(err)
		a.Zero(got.Pin.Number)
		a.NoError(r.Close())
	}
}

func TestV3RouteEncoding(t *testing.T) {
	a := require.New(t)
	d := v3ClientData{}
	old, err := d.encode()
	a.NoError(err)
	a.NotContains(string(old), "Routes")
	for app := uint8(2); app <= 3; app++ {
		for i := 1; i <= v3MaxPins; i++ {
			for _, role := range []serviceaddr.Role{serviceaddr.Relay, serviceaddr.Broker} {
				r := v3RoutePreference{Key: v3RouteKey{App: app, Role: role}, Peer: 1, Pair: 1, Service: 1, Address: "udp://broker:1"}
				r.Key.Contact[0], r.Installation[0] = byte(i), 1
				if role == serviceaddr.Relay {
					r.Address = "wss://x:443/" + strings.Repeat("x", serviceaddr.MaxAddress-len("wss://x:443/"))
				}
				d.Routes = append(d.Routes, r)
			}
		}
	}
	a.True(validRoutes(d.Routes))
	wire, err := json.Marshal(d.Routes)
	a.NoError(err)
	a.Less(len(wire), v3RoutesLimit)
	a.False(validRoutes([]v3RoutePreference{d.Routes[0], d.Routes[0]}))
	d.Routes[0].AllowPrivatePeers = true
	a.False(validRoutes(d.Routes))
}

func TestV3ContactsWithoutHistory(t *testing.T) {
	a := require.New(t)
	store, path, pass := testV3Writer(t)
	o, err := v3TestOwner(store, nil)
	a.NoError(err)
	a.NoError(o.Ledger.EnableClient(2))
	p := pairForBrokerV3(t, o)
	_, err = p.Ledger.Settings(&V3Settings{DisableHistory: true})
	a.NoError(err)
	a.NoError(p.Close())

	reopened, err := V3TestReopen(path, pass)
	a.NoError(err)
	defer func() { a.NoError(reopened.Close()) }()
	a.NoError(reopened.Ledger.EnableClient(2))
	r := pairForBrokerV3(t, reopened)
	check := func(paired, eligible bool) {
		t.Helper()
		rows, err := r.Ledger.Contacts()
		a.NoError(err)
		a.Len(rows, 1)
		a.True(rows[0].Identity == p.pin.Identity && rows[0].Ref == p.pin.Contact)
		a.Equal(paired, rows[0].Paired)
		a.Equal(eligible, rows[0].Eligible)
	}
	history, _, err := r.Ledger.History()
	a.NoError(err)
	a.Empty(history)
	check(true, true)
	a.NoError(r.edit(func(v *peerstate.Relationship) error {
		check, err := v.Arm(v.PairRevision)
		if err != nil {
			return err
		}
		_, _, err = v.Compare(check, peerstate.Generation{}, false)
		return err
	}))
	check(true, false)
	a.NoError(r.edit(func(v *peerstate.Relationship) error {
		return v.Revoke(v.PairRevision)
	}))
	check(false, false)
}
