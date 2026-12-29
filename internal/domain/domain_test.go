package domain

import (
	"encoding/hex"
	"encoding/json/v2"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDomains(t *testing.T) {
	a := require.New(t)
	data, err := os.ReadFile("../../docs/rfc/testdata/v3/components.json")
	a.NoError(err)
	var corpus struct {
		Format string `json:"format"`
		Cases  []struct {
			ID    string `json:"id"`
			Input struct {
				Names []string `json:"names"`
			} `json:"input"`
			Expected struct {
				Prefixes []string `json:"prefixes_hex"`
			} `json:"expected"`
		} `json:"cases"`
	}
	a.NoError(json.Unmarshal(data, &corpus))
	a.Equal("kamune-vectors/1", corpus.Format)
	var names, prefixes []string
	for _, c := range corpus.Cases {
		if c.ID == "core.domains" {
			a.Nil(names)
			names, prefixes = c.Input.Names, c.Expected.Prefixes
		}
	}
	labels := [...]label{
		PeerFingerprint, DeploymentFingerprint, RelayServiceID, BrokerServiceID,

		PeerTranscript, PeerKEXInfo, PeerKEXExport, PeerHandshakeSecret,
		PeerTrafficSecret, PeerRecordAD, PeerResponderSign, PeerInitiatorSign,
		PeerResponderFinished, PeerInitiatorFinished, PeerConfirmFinished,
		PeerHandshakeAD, PeerResponderAuthKey, PeerInitiatorAuthKey,
		PeerConfirmKey, PeerSessionID, PeerExporter, PeerFrameSign,
		PeerC2SKey, PeerS2CKey,

		RelayTranscript, RelayKEXInfo, RelayKEXExport, RelayHandshakeSecret,
		RelayTrafficSecret, RelayRecordAD, RelayServerSign, RelayServerFinished,
		RelayAccessBinder, RelayAccessMix, RelayC2SKey, RelayC2SNonceBase,
		RelayS2CKey, RelayS2CNonceBase,

		BrokerTranscript, BrokerKEXInfo, BrokerKEXExport, BrokerHandshakeSecret,
		BrokerTrafficSecret, BrokerRecordAD, BrokerHelloCommitment, BrokerCookie,
		BrokerServerSign, BrokerServerFinished, BrokerClientFinished, BrokerReady,
		BrokerC2SKey, BrokerC2SNonceBase, BrokerS2CKey, BrokerS2CNonceBase,

		PairCommitment, PairLoSign, PairHiSign, PairLoConfirm, PairHiConfirm, PairRoot,
		ReconnectRoot, RelayStatic, BrokerStatic, RelayReconnect, P2PPunch, BrokerRID,
	}
	a.Len(labels, 66)
	a.Len(names, len(labels))
	a.Len(prefixes, len(labels))
	var seen []string
	for i, l := range labels {
		a.Equal(names[i], string(l))
		p := l.Prefix()
		a.Equal(prefixes[i], hex.EncodeToString(p), l)
		a.Equal(len(l), int(p[0]))
		// All framed domains, including the signing contexts, must be
		// prefix-free across roles and protocols.
		for _, other := range seen {
			a.False(strings.HasPrefix(string(p), other), l)
			a.False(strings.HasPrefix(other, string(p)), l)
		}
		seen = append(seen, string(p))

		// Retired peer, relay, broker and token families, and the
		// unchanged UDP path, must stay outside the registry.
		for _, old := range []string{
			"kamune/2 ", "kamune2 ", "kamune/transport-sign/v1",
			"kamune relayleg v2 ", "kamune broker v2",
			"kamune/relay-reconnect/v1/", "kamune udp ",
		} {
			a.False(strings.HasPrefix(string(l), old), l)
			a.False(strings.HasPrefix(string(p), old), l)
		}
		clear(p)
		a.Equal(prefixes[i], hex.EncodeToString(l.Prefix()))
	}
}
