package peer

import (
	"crypto/rand"
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/pkg/attest"
)

type routeDirection struct {
	Direction string `json:"direction_hex"`
	Relay     string `json:"relay_token_hex"`
	Broker    string `json:"broker_token_hex"`
	RID       string `json:"rid_hex"`
}

type pairedExample struct {
	Root       string            `json:"prk_pair_hex"`
	Directions [2]routeDirection `json:"listeners"`
	Knock      string            `json:"direct_knock_key_hex"`
}

type poolExample struct {
	Index string `json:"index_hex"`
	Token string `json:"relay_token_hex"`
}

type routeExample struct {
	Root string         `json:"reconnect_root_hex"`
	Pool [3]poolExample `json:"pool"`
	Pair *pairedExample `json:"paired,omitempty"`
}

type routingVector struct {
	ID    string `json:"id"`
	Input struct {
		Deployment string `json:"deployment_source"`
		Source     string `json:"source,omitempty"`
		Invitation string `json:"invitation_token_hex,omitempty"`
	} `json:"input"`
	Expected struct {
		Broker string        `json:"broker_id_hex"`
		Relay  string        `json:"relay_id_hex,omitempty"`
		Routes *routeExample `json:"routes,omitempty"`
		RID    string        `json:"invitation_rid_hex,omitempty"`
	} `json:"expected"`
}

// Only tests inspect credential bytes. Recompute both service IDs
// independently from the same complete synthetic deployment identity.
func routeIDs(t testing.TB, deployment attest.PublicIdentity, invitation bool) routingVector {
	t.Helper()
	a := require.New(t)
	var v routingVector
	v.Input.Deployment = "core.identity"
	broker, err := deployment.BrokerServiceID()
	a.NoError(err)
	v.Expected.Broker = hex.EncodeToString(broker[:])
	if !invitation {
		relay, err := deployment.RelayServiceID()
		a.NoError(err)
		v.Expected.Relay = hex.EncodeToString(relay[:])
	}
	return v
}

func invitationRID(t testing.TB, deployment attest.PublicIdentity, raw []byte) routingVector {
	t.Helper()
	a := require.New(t)
	v := routeIDs(t, deployment, true)
	v.ID = "routing.one-time"
	v.Input.Invitation = hex.EncodeToString(raw)
	b, err := (brokerService{deployment}).oneTime(raw)
	a.NoError(err)
	defer b.discard()
	id, err := b.rid()
	a.NoError(err)
	defer id.discard()
	v.Expected.RID = hex.EncodeToString(id.value[:])
	return v
}

func (e rootExample) routes(t testing.TB, deployment attest.PublicIdentity, side int) routingVector {
	t.Helper()
	a := require.New(t)
	v := routeIDs(t, deployment, false)
	v.ID = "routing." + e.source
	v.Input.Source = e.source
	_, root := e.derive(t, side)
	pool, err := newRelayPool(root)
	a.NoError(err)
	defer pool.discard()
	out := &routeExample{Root: hex.EncodeToString(root)}
	v.Expected.Routes = out
	for i := range out.Pool {
		token, err := pool.token(relayService{deployment}, byte(i))
		a.NoError(err)
		out.Pool[i] = poolExample{hex.EncodeToString([]byte{byte(i)}), hex.EncodeToString(token.value[:])}
		token.discard()
	}
	// Continuation and fallback recordings have no pair authorization
	// inputs. They only replace R and cannot confer a new static root.
	if e.pair == nil {
		return v
	}
	pair, err := newPairRoutes(e.roles[side].Identity(), e.roles[1-side].Identity(), e.pair)
	a.NoError(err)
	defer pair.discard()
	knock, err := pair.knock()
	a.NoError(err)
	defer knock.discard()
	out.Pair = &pairedExample{Root: hex.EncodeToString(e.pair), Knock: hex.EncodeToString(knock.value[:])}
	for _, role := range []role{listener, dialer} {
		d, err := pair.direction(role)
		a.NoError(err)
		a.Contains([]byte{1, 2}, d)
		relay, err := pair.relay(relayService{deployment}, role)
		a.NoError(err)
		defer relay.discard()
		broker, err := pair.broker(brokerService{deployment}, role)
		a.NoError(err)
		defer broker.discard()
		id, err := broker.rid()
		a.NoError(err)
		defer id.discard()
		a.Empty(out.Pair.Directions[d-1].Direction)
		out.Pair.Directions[d-1] = routeDirection{
			Direction: hex.EncodeToString([]byte{d}),
			Relay:     hex.EncodeToString(relay.value[:]),
			Broker:    hex.EncodeToString(broker.value[:]),
			RID:       hex.EncodeToString(id.value[:]),
		}
	}
	return v
}

func TestRoutingVectors(t *testing.T) {
	a := require.New(t)
	deployment := routingDeployment(t)
	sources := rootExamples(t)
	frozen := readVectors(t, "routing", func() []routingVector {
		var token [32]byte
		rand.Read(token[:])
		defer clear(token[:])
		list := []routingVector{invitationRID(t, deployment, token[:])}
		for _, e := range sources {
			list = append(list, e.routes(t, deployment, 0))
		}
		return list
	})
	a.Len(frozen, len(sources)+1)
	a.Equal(frozen[0], invitationRID(t, deployment, fromHex(t, frozen[0].Input.Invitation)))
	for i, e := range sources {
		t.Run(e.source, func(t *testing.T) {
			for side := range 2 {
				require.New(t).Equal(frozen[i+1], e.routes(t, deployment, side))
			}
		})
	}
}
