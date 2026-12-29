package engine

import (
	"bytes"
	"encoding/json/v2"
	"errors"
	"slices"
	"time"
	"unicode"
	"unicode/utf8"

	bolt "go.etcd.io/bbolt"

	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/internal/peerstate"
	"github.com/kamune-org/kamune/pkg/attest"
)

// Prototype limits for the separate local client leaf. Reserve space
// for settings even when no more whole messages fit.
const (
	v3HistoryLimit = 256 << 10
	v3ClientLimit  = v3HistoryLimit + 8192 + v3RoutesLimit
	v3MessageLimit = 1024
)

var (
	ErrV3Client      = errors.New("invalid v3 client data")
	ErrV3HistoryFull = errors.New("history full, message not saved")
)

type V3Settings struct {
	LocalName      string `json:"local_name"`
	Theme          string `json:"theme"`
	LogLevel       string `json:"log_level"`
	DisableHistory bool   `json:"disable_history"`
}

func (v V3Settings) Valid() bool {
	if len(v.LocalName) > 128 || !utf8.ValidString(v.LocalName) {
		return false
	}
	for _, r := range v.LocalName {
		if !unicode.IsPrint(r) {
			return false
		}
	}
	switch v.Theme {
	case "", "system", "light", "dark":
	default:
		return false
	}
	switch v.LogLevel {
	case "", "debug", "info", "warn", "error":
		return true
	}
	return false
}

// The order of this slice is authoritative, even if a clock goes
// backwards. The remote timestamp is for presentation only.
type V3Message struct {
	Stored time.Time `json:"stored"`
	Sent   time.Time `json:"sent"`
	Data   []byte    `json:"data"`
	Owner  uint64    `json:"owner"`
	Local  bool      `json:"local"`
}

type v3Thread struct {
	ID       peerstate.ID
	Identity []byte
	Messages []V3Message
	Contact  peerpin.Contact
	Revision uint64
	Created  int64
}

type v3ClientData struct {
	History  []v3Thread
	Routes   []v3RoutePreference `json:",omitempty"`
	Settings [3]V3Settings
}

func (d *v3ClientData) discard() {
	for _, thread := range d.History {
		for _, m := range thread.Messages {
			clear(m.Data)
		}
	}
	*d = v3ClientData{}
}

func (d *v3ClientData) encode() ([]byte, error) {
	// Reserve the same space for settings regardless of current values.
	body, err := json.Marshal(d.History)
	if err != nil {
		return nil, err
	}
	clear(body)
	if len(body) > v3HistoryLimit {
		return nil, ErrV3HistoryFull
	}
	return json.Marshal(d)
}

func (h v3Header) clientAD(wire []byte) []byte {
	return append(h.ad("client", wire), 1)
}

func (p v3PinCipher) loadClient(
	b *bolt.Bucket, ad []byte, local attest.PublicIdentity,
) (v3ClientData, error) {
	var d v3ClientData
	raw, err := p.cipher.DecryptWithAD(b.Get([]byte("client")), ad)
	if err != nil {
		return d, ErrV3Client
	}
	defer clear(raw)
	err = json.Unmarshal(raw, &d, json.RejectUnknownMembers(true))
	if err != nil || !d.valid(local, raw) {
		d.discard()
		return d, ErrV3Client
	}
	return d, nil
}

func (d *v3ClientData) valid(local attest.PublicIdentity, raw []byte) bool {
	if !validRoutes(d.Routes) {
		return false
	}
	for _, s := range d.Settings {
		if !s.Valid() {
			return false
		}
	}
	n := 0
	for _, t := range d.History {
		id, err := attest.ParsePublicIdentity(t.Identity)
		if err != nil || id == local || t.Contact == (peerpin.Contact{}) ||
			t.Revision == 0 || !t.ID.Valid() || t.Created <= 0 || len(t.Messages) == 0 {
			return false
		}
		n += len(t.Messages)
		var owner uint64
		for _, m := range t.Messages {
			if m.Owner == 0 || m.Owner < owner || m.Stored.IsZero() {
				return false
			}
			owner = m.Owner
		}
	}
	if n > v3MessageLimit {
		return false
	}
	encoded, err := d.encode()
	defer clear(encoded)
	return err == nil && bytes.Equal(encoded, raw)
}

func (p v3PinCipher) saveClient(
	b *bolt.Bucket, local attest.PublicIdentity, raw []byte,
) error {
	wire, err := local.MarshalBinary()
	if err != nil {
		return err
	}
	h := v3Header{id: b.Get([]byte("id")), salt: b.Get([]byte("salt"))}
	return b.Put([]byte("client"), p.cipher.EncryptWithAD(raw, h.clientAD(wire)))
}

// Never mutate a published slice when staging an append.
func (d *v3ClientData) appendChat(
	pin peerpin.Revision, s *peerstate.Entry, m V3Message,
) error {
	if len(m.Data) > v3HistoryLimit {
		return ErrV3HistoryFull
	}
	id, err := pin.Identity.MarshalBinary()
	if err != nil {
		return err
	}
	n, index := 0, -1
	for i, t := range d.History {
		n += len(t.Messages)
		if t.ID == s.ID && t.Contact == pin.Contact && t.Revision == pin.Number &&
			t.Created == s.Created.UTC() && bytes.Equal(t.Identity, id) {
			index = i
		}
	}
	if n >= v3MessageLimit {
		return ErrV3HistoryFull
	}
	m.Owner = s.Owner
	m.Data = append([]byte{}, m.Data...)
	d.History = slices.Clone(d.History)
	if index < 0 {
		d.History = append(d.History, v3Thread{
			Identity: id, Contact: pin.Contact, Revision: pin.Number,
			ID: s.ID, Created: s.Created.UTC(), Messages: []V3Message{m},
		})
	} else {
		t := &d.History[index]
		t.Messages = append(slices.Clone(t.Messages), m)
	}
	return nil
}

// Hold the same writer lock as ledger transitions. The client image
// has no authority over the ledger, service book or pin revisions.
func (s *v3Context) saveClient(next v3ClientData) error {
	raw, err := next.encode()
	if err != nil {
		return err
	}
	defer clear(raw)
	if len(raw) > v3ClientLimit {
		return ErrV3HistoryFull
	}
	if s.db != nil {
		var image [32]byte
		committing := false
		err = s.db.Update(func(tx *bolt.Tx) error {
			b, _, err := s.load(tx)
			if err != nil {
				s.stopPairUse()
				return err
			}
			if err = s.pins.saveClient(b, s.key.Identity(), raw); err != nil {
				return err
			}
			image = v3Image(b)
			committing = true
			return nil
		})
		if err != nil {
			if committing {
				return errors.Join(ErrV3Uncertain, err, s.closeLocked())
			}
			return err
		}
		s.image = image
	}
	s.client = next
	return nil
}
