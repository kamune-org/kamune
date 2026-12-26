package peercred

import (
	"crypto/sha512"

	"github.com/kamune-org/kamune/internal/domain"
	"github.com/kamune-org/kamune/pkg/attest"
)

// Deployment owns both role handles for one installation. Only the owner
// may issue handles or close the shared credential. A service receives
// only the handle for its own role.
type Deployment struct{ owner *signer }

// Distinct private fields prevent conversion between these handles and
// the owner or a peer Key. Neither handle exposes a generic signer.
type RelaySigner struct{ relay *signer }
type BrokerSigner struct{ broker *signer }

// DeploymentFromSeeds takes independent deployment seeds. The storage
// owner must compare the entire identity before publishing any handle.
// This function never creates or repairs a missing credential.
func DeploymentFromSeeds(ed, ml []byte) (Deployment, error) {
	s, err := newSigner(ed, ml)
	return Deployment{owner: s}, err
}

func (d Deployment) Identity() attest.PublicIdentity {
	return d.owner.identity()
}

func (d Deployment) Relay() RelaySigner {
	return RelaySigner{relay: d.owner}
}

func (d Deployment) Broker() BrokerSigner {
	return BrokerSigner{broker: d.owner}
}

// Close disables all aliases of both roles and waits for active signers.
func (d Deployment) Close() {
	d.owner.close()
}

func (r RelaySigner) Identity() attest.PublicIdentity {
	return r.relay.identity()
}

func (b BrokerSigner) Identity() attest.PublicIdentity {
	return b.broker.identity()
}

// SignRelay requires the RFC009 §6.3 checkpoint T(C,S[:3144]).
func (r RelaySigner) SignRelay(t [sha512.Size]byte) ([]byte, error) {
	return r.relay.sign(append(domain.RelayServerSign.Prefix(), t[:]...))
}

// SignBroker requires RFC011 §6.1's logical T(P,B,C,S[:3155]). Cache the
// original proof with the response for retries.
func (b BrokerSigner) SignBroker(t [sha512.Size]byte) ([]byte, error) {
	return b.broker.sign(append(domain.BrokerServerSign.Prefix(), t[:]...))
}

func VerifyRelay(
	id attest.PublicIdentity, t [sha512.Size]byte, proof []byte,
) error {
	return verify(id, append(domain.RelayServerSign.Prefix(), t[:]...), proof)
}

func VerifyBroker(
	id attest.PublicIdentity, t [sha512.Size]byte, proof []byte,
) error {
	return verify(id, append(domain.BrokerServerSign.Prefix(), t[:]...), proof)
}
