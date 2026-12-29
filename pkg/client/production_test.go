//go:build !kamune_v3_profile && !kamune_v3_integration

package client_test

import (
	"reflect"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/pkg/client"
	"github.com/kamune-org/kamune/pkg/relayconn"
	"github.com/kamune-org/kamune/pkg/relayconn/broker"
)

func TestProductionBoundary(t *testing.T) {
	a := require.New(t)
	for _, app := range []uint8{client.Bus, client.Terminal, client.Daemon} {
		c, err := client.New(t.Context(), app, relayconn.Client{}, client.Keychain{})
		a.Error(err)
		a.Nil(c)
	}
	for _, typ := range []reflect.Type{
		reflect.TypeFor[*client.Client](),
		reflect.TypeFor[*client.Profile](),
		reflect.TypeFor[*broker.Client](),
	} {
		for _, method := range []string{"TestBrokerSocket", "TestDropDirect",
			"TestAdvertise", "TestSocket", "Prompts", "ForContact", "Next"} {
			_, found := typ.MethodByName(method)
			a.False(found, "%s exposes %s", typ, method)
		}
	}
	_, found := reflect.TypeFor[broker.Client]().FieldByName("Socket")
	a.False(found)
}
