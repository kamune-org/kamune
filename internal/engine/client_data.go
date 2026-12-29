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

// Provisional limits for the separate local client leaf. Reserve space
// for settings even when no more whole messages fit.
const (
	historyLimit = 256 << 10
	clientLimit  = historyLimit + 8192 + routesLimit
	messageLimit = 1024
)

var (
	ErrClient      = errors.New("invalid v3 client data")
	ErrHistoryFull = errors.New("history full, message not saved")
)

type Settings struct {
	LocalName      string `json:"local_name"`
	Theme          string `json:"theme"`
	LogLevel       string `json:"log_level"`
	DisableHistory bool   `json:"disable_history"`
}

func (v Settings) Valid() bool {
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
type Message struct {
	Stored time.Time `json:"stored"`
	Sent   time.Time `json:"sent"`
	Data   []byte    `json:"data"`
	Owner  uint64    `json:"owner"`
	Local  bool      `json:"local"`
}

type thread struct {
	ID       peerstate.ID
	Identity []byte
	Messages []Message
	Contact  peerpin.Contact
	Revision uint64
	Created  int64
}

type clientData struct {
	History  []thread
	Routes   []routePreference `json:",omitempty"`
	Settings [3]Settings
}

func (d *clientData) discard() {
	for _, thread := range d.History {
		for _, m := range thread.Messages {
			clear(m.Data)
		}
	}
	*d = clientData{}
}

func (d *clientData) encode() ([]byte, error) {
	// Reserve the same space for settings regardless of current values.
	body, err := json.Marshal(d.History)
	if err != nil {
		return nil, err
	}
	clear(body)
	if len(body) > historyLimit {
		return nil, ErrHistoryFull
	}
	return json.Marshal(d)
}

func (h storeHeader) clientAD(wire []byte) []byte {
	return append(h.ad("client", wire), 1)
}

func (p pinCipher) loadClient(
	b *bolt.Bucket, ad []byte, local attest.PublicIdentity,
) (clientData, error) {
	var d clientData
	raw, err := p.cipher.DecryptWithAD(b.Get([]byte("client")), ad)
	if err != nil {
		return d, ErrClient
	}
	defer clear(raw)
	err = json.Unmarshal(raw, &d, json.RejectUnknownMembers(true))
	if err != nil || !d.valid(local, raw) {
		d.discard()
		return d, ErrClient
	}
	return d, nil
}

func (d *clientData) valid(local attest.PublicIdentity, raw []byte) bool {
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
	if n > messageLimit {
		return false
	}
	encoded, err := d.encode()
	defer clear(encoded)
	return err == nil && bytes.Equal(encoded, raw)
}

func (p pinCipher) saveClient(
	b *bolt.Bucket, local attest.PublicIdentity, raw []byte,
) error {
	wire, err := local.MarshalBinary()
	if err != nil {
		return err
	}
	h := storeHeader{id: b.Get([]byte("id")), salt: b.Get([]byte("salt"))}
	return b.Put([]byte("client"), p.cipher.EncryptWithAD(raw, h.clientAD(wire)))
}

// Never mutate a published slice when staging an append.
func (d *clientData) appendChat(
	pin peerpin.Revision, s *peerstate.Entry, m Message,
) error {
	if len(m.Data) > historyLimit {
		return ErrHistoryFull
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
	if n >= messageLimit {
		return ErrHistoryFull
	}
	m.Owner = s.Owner
	m.Data = append([]byte{}, m.Data...)
	d.History = slices.Clone(d.History)
	if index < 0 {
		d.History = append(d.History, thread{
			Identity: id, Contact: pin.Contact, Revision: pin.Number,
			ID: s.ID, Created: s.Created.UTC(), Messages: []Message{m},
		})
	} else {
		t := &d.History[index]
		t.Messages = append(slices.Clone(t.Messages), m)
	}
	return nil
}

// Hold the same writer lock as ledger transitions. The client image
// has no authority over the ledger, service book or pin revisions.
func (s *storeContext) saveClient(next clientData) error {
	raw, err := next.encode()
	if err != nil {
		return err
	}
	defer clear(raw)
	if len(raw) > clientLimit {
		return ErrHistoryFull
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
			image = storeImage(b)
			committing = true
			return nil
		})
		if err != nil {
			if committing {
				return errors.Join(ErrUncertain, err, s.closeLocked())
			}
			return err
		}
		s.image = image
	}
	s.client = next
	return nil
}
