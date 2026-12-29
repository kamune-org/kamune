//go:build kamune_v3_integration

package relayconn

import (
	"github.com/kamune-org/kamune/internal/admit"
	"github.com/kamune-org/kamune/internal/peercred"
	"github.com/kamune-org/kamune/internal/relayhub"
	"github.com/kamune-org/kamune/pkg/relayconn/relayleg"
)

type V3TestService = Service

func V3TestNewService(
	hub *relayhub.Hub, access relayleg.ServiceAccess, signer peercred.RelaySigner,
	pending int, rate admit.Rate,
) (*Service, error) {
	return NewService(hub, access, signer, pending, rate)
}
