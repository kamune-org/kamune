package engine

import (
	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/internal/serviceaddr"
	"github.com/kamune-org/kamune/internal/servicepin"
)

// Each of Bus and daemon can select one relay and one broker per
// contact. Reserve space independently of history and local settings.
const (
	routeCount  = 2 * 2 * maxPins
	routesLimit = routeCount * (serviceaddr.MaxAddress + 512)
)

type routeKey struct {
	Contact peerpin.Contact
	App     uint8
	Role    serviceaddr.Role
}

// These revisions advance on every replacement, revocation or change
// of authority. No generation, credential or prior session is copied.
type routePreference struct {
	Address                        string
	Peer, Pair, Authority, Service uint64
	Key                            routeKey
	Installation                   servicepin.Installation
	AllowPrivatePeers              bool
}

func validRoutes(routes []routePreference) bool {
	if len(routes) > routeCount {
		return false
	}
	seen := make(map[routeKey]bool, len(routes))
	for _, r := range routes {
		k := r.Key
		if k.App < 2 || k.App > 3 || k.Contact == (peerpin.Contact{}) ||
			r.Installation == (servicepin.Installation{}) || r.Peer == 0 ||
			r.Pair == 0 || r.Service == 0 || seen[k] ||
			r.AllowPrivatePeers && k.Role != serviceaddr.Broker {
			return false
		}
		addr, err := serviceaddr.Parse(r.Address, k.Role, serviceaddr.Manual)
		if err != nil || addr.String() != r.Address {
			return false
		}
		seen[k] = true
	}
	return true
}
