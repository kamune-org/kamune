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

func TestV3ProductionBoundary(t *testing.T) {
	a := require.New(t)
	for _, app := range []uint8{client.Bus, client.Terminal, client.Daemon} {
		c, err := client.NewV3(t.Context(), app, relayconn.Client{}, client.V3Keychain{})
		a.Error(err)
		a.Nil(c)
	}
	for _, typ := range []reflect.Type{
		reflect.TypeFor[*client.V3Client](),
		reflect.TypeFor[*client.V3Profile](),
		reflect.TypeFor[*broker.Client](),
	} {
		for _, method := range []string{"V3TestBrokerSocket", "V3TestDropDirect",
			"TestSocket", "Prompts", "ForContact", "Next"} {
			_, found := typ.MethodByName(method)
			a.False(found, "%s exposes %s", typ, method)
		}
	}
	_, found := reflect.TypeFor[broker.Client]().FieldByName("Socket")
	a.False(found)
}
