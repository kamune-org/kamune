// Package domain defines the RFC006 §6.2 assignments. RFC008 keeps its
// own literal inputs. Never derive a label from a wire value.
package domain

type label string

// Prefix returns a fresh copy of the length-prefixed ASCII domain.
// In a signature input this prefix appears once, with no algorithm context.
func (l label) Prefix() []byte {
	return append([]byte{byte(len(l))}, l...)
}

const (
	PeerFingerprint       label = "kamune/fingerprint/1/peer"
	DeploymentFingerprint label = "kamune/fingerprint/1/deployment"
	RelayServiceID        label = "kamune/service/1/relay"
	BrokerServiceID       label = "kamune/service/1/broker"
)

const (
	peer label = "kamune/peer/3/"

	PeerTranscript        = peer + "transcript"
	PeerKEXInfo           = peer + "kex-info"
	PeerKEXExport         = peer + "kex-export"
	PeerHandshakeSecret   = peer + "handshake-secret"
	PeerTrafficSecret     = peer + "traffic-secret"
	PeerRecordAD          = peer + "record-ad"
	PeerResponderSign     = peer + "responder-sign"
	PeerInitiatorSign     = peer + "initiator-sign"
	PeerResponderFinished = peer + "responder-finished"
	PeerInitiatorFinished = peer + "initiator-finished"
	PeerConfirmFinished   = peer + "confirm-finished"
	PeerHandshakeAD       = peer + "handshake-ad"
	PeerResponderAuthKey  = peer + "responder-auth-key"
	PeerInitiatorAuthKey  = peer + "initiator-auth-key"
	PeerConfirmKey        = peer + "confirm-key"
	PeerSessionID         = peer + "session-id"
	PeerExporter          = peer + "exporter"
	PeerFrameSign         = peer + "frame-sign"
	PeerC2SKey            = peer + "c2s-key"
	PeerS2CKey            = peer + "s2c-key"
)

const (
	relay label = "kamune/relay/3/"

	RelayTranscript      = relay + "transcript"
	RelayKEXInfo         = relay + "kex-info"
	RelayKEXExport       = relay + "kex-export"
	RelayHandshakeSecret = relay + "handshake-secret"
	RelayTrafficSecret   = relay + "traffic-secret"
	RelayRecordAD        = relay + "record-ad"
	RelayServerSign      = relay + "server-sign"
	RelayServerFinished  = relay + "server-finished"
	RelayAccessBinder    = relay + "access-binder"
	RelayAccessMix       = relay + "access-mix"
	RelayC2SKey          = relay + "c2s-key"
	RelayC2SNonceBase    = relay + "c2s-nonce-base"
	RelayS2CKey          = relay + "s2c-key"
	RelayS2CNonceBase    = relay + "s2c-nonce-base"
)

const (
	broker label = "kamune/broker/3/"

	BrokerTranscript      = broker + "transcript"
	BrokerKEXInfo         = broker + "kex-info"
	BrokerKEXExport       = broker + "kex-export"
	BrokerHandshakeSecret = broker + "handshake-secret"
	BrokerTrafficSecret   = broker + "traffic-secret"
	BrokerRecordAD        = broker + "record-ad"
	BrokerHelloCommitment = broker + "hello-commitment"
	BrokerCookie          = broker + "cookie"
	BrokerServerSign      = broker + "server-sign"
	BrokerServerFinished  = broker + "server-finished"
	BrokerClientFinished  = broker + "client-finished"
	BrokerReady           = broker + "ready"
	BrokerC2SKey          = broker + "c2s-key"
	BrokerC2SNonceBase    = broker + "c2s-nonce-base"
	BrokerS2CKey          = broker + "s2c-key"
	BrokerS2CNonceBase    = broker + "s2c-nonce-base"
)

const (
	pair label = "kamune/pair/1/"

	PairCommitment = pair + "commitment"
	PairLoSign     = pair + "lo-sign"
	PairHiSign     = pair + "hi-sign"
	PairLoConfirm  = pair + "lo-confirm"
	PairHiConfirm  = pair + "hi-confirm"
	PairRoot       = pair + "root"
)

const (
	routing label = "kamune/routing/1/"

	ReconnectRoot  = routing + "reconnect-root"
	RelayStatic    = routing + "relay-static"
	BrokerStatic   = routing + "broker-static"
	RelayReconnect = routing + "relay-reconnect"
	P2PPunch       = routing + "p2p-punch"
	BrokerRID      = routing + "broker-rid"
)
