package invitation

import (
	"crypto/rand"
	"encoding/base32"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"flag"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/peercred"
	"github.com/kamune-org/kamune/internal/serviceaddr"
)

const (
	vectorDir    = "../../docs/rfc/testdata/v3/"
	vectorFormat = "kamune-vectors/1"
)

var generate = flag.String("write-v3-vectors", "", "create missing invitation fixtures")

type example struct {
	ID    string `json:"id"`
	Input struct {
		Endpoint  string `json:"endpoint"`
		Instance  string `json:"instance_hex"`
		Token     string `json:"token_hex"`
		Inviter   string `json:"inviter_hex"`
		Created   uint64 `json:"created_s,string"`
		Requested uint64 `json:"requested_expiry_s,string"`
		Offer     uint64 `json:"offer_cutoff_s,string,omitzero"`
		Channel   uint64 `json:"channel_cutoff_s,string,omitzero"`
	} `json:"input"`
	Expected struct {
		Expiry  uint64 `json:"effective_expiry_s,string"`
		Payload string `json:"payload_hex"`
		Link    string `json:"link"`
	} `json:"expected"`
}

type examples struct {
	Format string    `json:"format"`
	Cases  []example `json:"cases"`
}

func source(t testing.TB, filename, id string) jsontext.Value {
	t.Helper()
	a := require.New(t)
	b, err := os.ReadFile(vectorDir + filename)
	a.NoError(err)
	var data struct {
		Format string           `json:"format"`
		Cases  []jsontext.Value `json:"cases"`
	}
	a.NoError(json.Unmarshal(b, &data))
	a.Equal(vectorFormat, data.Format)
	for _, raw := range data.Cases {
		var item struct {
			ID string `json:"id"`
		}
		a.NoError(json.Unmarshal(raw, &item))
		if item.ID == id {
			return raw
		}
	}
	t.Fatalf("missing source %s", id)
	return nil
}

func unhex(t testing.TB, s string, size int) []byte {
	t.Helper()
	a := require.New(t)
	b, err := hex.DecodeString(s)
	a.NoError(err)
	a.Len(b, size)
	return b
}

// Derive the two constraints independently of the link under test.
// The older relay.cutoff example uses core.identity in both roles.
// New examples use peer.new's responder as the inviter.
func digests(t testing.TB, shared bool) ([32]byte, [32]byte) {
	t.Helper()
	a := require.New(t)
	load := func(file, id, prefix string) peercred.Key {
		var v struct {
			Input map[string]string `json:"input"`
		}
		a.NoError(json.Unmarshal(source(t, file, id), &v))
		key, err := peercred.FromSeeds(unhex(t, v.Input[prefix+"ed25519_seed_hex"], 32),
			unhex(t, v.Input[prefix+"mldsa65_seed_hex"], 32))
		a.NoError(err)
		t.Cleanup(key.Close)
		return key
	}
	service := load("components.json", "core.identity", "")
	inviter := service
	if !shared {
		inviter = load("peer-new.json", "peer.new", "responder_")
		a.NotEqual(service.Identity(), inviter.Identity())
	}
	dp, err := service.Identity().DeploymentFingerprint()
	a.NoError(err)
	peer, err := inviter.Identity().PeerFingerprint()
	a.NoError(err)
	return dp, peer
}

func (v example) materialize(t testing.TB) payload {
	t.Helper()
	a := require.New(t)
	in := v.Input
	dp, inviter := digests(t, v.ID == "relay.cutoff")
	ep, err := serviceaddr.ParseShared(in.Endpoint)
	a.NoError(err)
	a.Equal(dp, ep.Digest())
	role := serviceaddr.Relay
	if ep.Transport() == serviceaddr.UDP {
		role = serviceaddr.Broker
	}
	entered, err := serviceaddr.Parse(in.Endpoint, role, serviceaddr.Imported)
	a.NoError(err)
	a.Equal(ep.Address(), entered)
	saved, err := serviceaddr.ParseKey(entered.Key().String())
	a.NoError(err)
	a.Equal(ep.Address().Key(), saved)
	a.Equal(inviter[:], unhex(t, in.Inviter, 32))
	source := testTime()
	at := source.sample(0, 0)
	request := lifetime{in.Created, in.Requested}
	client, err := startDeadline(request, at)
	a.NoError(err)
	hard := in.Offer
	if ep.Transport() == serviceaddr.UDP {
		a.Zero(hard)
		hard = in.Channel
	} else {
		a.Zero(in.Channel)
	}
	a.Positive(hard)
	accepted, err := request.capAt(at.wall, maximum, time.Unix(int64(hard), 0))
	a.NoError(err)
	instance := [16]byte(unhex(t, in.Instance, 16))
	a.NoError(client.bind(at, instance, accepted.expiry))
	a.Equal(accepted, client.window)
	return payload{endpoint: ep, instance: client.instance,
		ticket:  token{raw: [32]byte(unhex(t, in.Token, 32))},
		inviter: inviter, window: client.window}
}

func (v example) check(t testing.TB) {
	t.Helper()
	a := require.New(t)
	want := v.materialize(t)
	defer want.discard()
	a.Equal(v.Expected.Expiry, want.window.expiry)
	raw := unhex(t, v.Expected.Payload, fixedSize+len(v.Input.Endpoint))
	wire, err := want.encode()
	a.NoError(err)
	a.Equal(raw, wire)
	got, err := decodePayload(raw)
	a.NoError(err)
	a.Equal(want, got)
	text, err := want.link()
	a.NoError(err)
	a.Equal(v.Expected.Link, text)
	c := testTime()
	parsed, d, err := parseLink(v.Expected.Link, c.sample(time.Second, 0))
	a.NoError(err)
	a.Equal(want, parsed)
	a.Equal(want.instance, d.instance)
	a.Equal(want.window, d.window)
	emitted, err := parsed.link()
	a.NoError(err)
	a.Equal(v.Expected.Link, emitted)
	a.LessOrEqual(len(emitted), 834)
	if v.ID == "invite.maximum" {
		a.Len(wire, 613)
		a.Len(emitted, 834)
	}
}

func TestExistingRelayCutoff(t *testing.T) {
	a := require.New(t)
	var v example
	a.NoError(json.Unmarshal(source(t, "components.json", "relay.cutoff"), &v, json.RejectUnknownMembers(true)))
	v.check(t)
	a.Equal(uint64(86400), v.Input.Requested-v.Input.Created)
	a.Equal(uint64(600), v.Expected.Expiry-v.Input.Created)
}

type carrierCase struct {
	name, address string
	request, hard uint64
}

func carriers() []carrierCase {
	return []carrierCase{
		{"tcp", "tcp://192.0.2.1:1", 3600, 600},
		{"tls", "tls://[2001:db8::1]:65535", 86400, 86400},
		{"ws", "ws://xn--bcher-kva.example:80/Room%20A/2", 120, 600},
		{"wss", "wss://relay.example:443", 86400, 600},
		{"udp", "udp://broker.example:2555", 86400, 3600},
		{"maximum", longest(), 1800, 600},
	}
}

func (tc carrierCase) capture(t testing.TB, dp, inviter [32]byte) example {
	t.Helper()
	a := require.New(t)
	token, err := freshToken()
	a.NoError(err)
	defer clear(token.raw[:])
	var instance [16]byte
	rand.Read(instance[:])
	a.NotZero(instance)
	v := example{ID: "invite." + tc.name}
	in := &v.Input
	text := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(dp[:])
	in.Endpoint = tc.address + "?dp=d1-" + strings.ToLower(text)
	in.Inviter = hex.EncodeToString(inviter[:])
	in.Instance = hex.EncodeToString(instance[:])
	in.Token = hex.EncodeToString(token.raw[:])
	in.Created, in.Requested = epoch, epoch+tc.request
	if tc.name == "udp" {
		in.Channel = epoch + tc.hard
	} else {
		in.Offer = epoch + tc.hard
	}
	p := v.materialize(t)
	defer p.discard()
	wire, err := p.encode()
	a.NoError(err)
	v.Expected.Expiry = p.window.expiry
	v.Expected.Payload = hex.EncodeToString(wire)
	v.Expected.Link, err = p.link()
	a.NoError(err)
	v.check(t)
	return v
}

func TestInvitationVectors(t *testing.T) {
	a := require.New(t)
	file := vectorDir + "invitations.json"
	list := carriers()
	dp, inviter := digests(t, false)
	// RFC006 §9. Only an explicit request may create a missing file.
	if *generate == "invitations" {
		out := examples{Format: vectorFormat}
		for _, tc := range list {
			out.Cases = append(out.Cases, tc.capture(t, dp, inviter))
		}
		raw, err := json.Marshal(out, json.Deterministic(true), jsontext.WithIndent("  "))
		a.NoError(err)
		f, err := os.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
		a.NoError(err)
		_, err = f.Write(append(raw, '\n'))
		a.NoError(f.Close())
		a.NoError(err)
	}
	raw, err := os.ReadFile(file)
	a.NoError(err)
	var frozen examples
	a.NoError(json.Unmarshal(raw, &frozen, json.RejectUnknownMembers(true)))
	a.Equal(vectorFormat, frozen.Format)
	a.Len(frozen.Cases, len(list))
	seen := make(map[string]bool)
	for i, tc := range list {
		v := frozen.Cases[i]
		a.Equal("invite."+tc.name, v.ID)
		a.Equal(tc.address+testDP, v.Input.Endpoint)
		a.Equal(uint64(epoch), v.Input.Created)
		a.Equal(tc.request, v.Input.Requested-v.Input.Created)
		a.Equal(tc.hard, max(v.Input.Channel, v.Input.Offer)-v.Input.Created)
		a.Equal(min(tc.request, tc.hard), v.Expected.Expiry-v.Input.Created)
		for _, value := range []string{v.Input.Token, v.Input.Instance} {
			a.False(seen[value])
			seen[value] = true
		}
		t.Run(v.ID, func(t *testing.T) { v.check(t) })
	}
}
