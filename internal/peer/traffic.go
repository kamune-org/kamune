package peer

import (
	"crypto/sha512"
	"encoding/base32"
	"errors"
	"io"

	"golang.org/x/crypto/chacha20poly1305"

	"github.com/kamune-org/kamune/internal/domain"
	"github.com/kamune-org/kamune/internal/peercred"
)

var ErrOutcome = errors.New("peer handshake has no permitted success")

// tentativeID is for reservation only. The owner must independently
// check retained IDs and authorize the operation before attachment.
func (h *handshake) tentativeID() (sessionID, error) {
	if h.next != confirm+1 || !h.req.permitsSuccess(h.result) {
		return "", ErrOutcome
	}
	if h.result.outcome == continued {
		return h.req.id, nil
	}
	final := h.digest()
	sum := sha512.Sum512(append(domain.PeerSessionID.Prefix(), final[:]...))
	id := sessionID(base32.StdEncoding.EncodeToString(sum[:15]))
	if id == h.req.id {
		return "", ErrOutcome
	}
	return id, nil
}

// reply prepares Confirm and allows the owner to reserve a successful
// outcome before transmission. Only a full, certain write can enable
// derivation. The caller owns rollback, durable fallback and transport
// closure on failure. No local attachment is committed here.
func (h *handshake) reply(
	d decision, reserve func(sessionID) error, write func([]byte) (int, error),
) (err error) {
	defer func() {
		if err != nil {
			h.discard()
		}
	}()
	if write == nil {
		return ErrState
	}
	wire, err := h.seal(confirm, peercred.Key{}, request{}, d)
	if err != nil {
		return err
	}
	if d.outcome != busy && d.outcome != stop {
		id, err := h.tentativeID()
		if err != nil {
			return err
		}
		if reserve == nil {
			return ErrState
		}
		if err := reserve(id); err != nil {
			return err
		}
	}
	n, err := write(wire)
	if err != nil {
		return err
	}
	if n != len(wire) {
		return io.ErrShortWrite
	}
	h.sent = true
	return nil
}

// Connection material remains private. Only a successful local attachment
// may install it. No part belongs in a persistent session record.
type connectionKeys struct {
	id       sessionID
	c2s      []byte
	s2c      []byte
	exporter []byte
	final    [sha512.Size]byte
}

func (k *connectionKeys) discard() {
	clear(k.c2s)
	clear(k.s2c)
	clear(k.exporter)
	*k = connectionKeys{}
}

// derive consumes the handshake, including on a refusal or any error.
func (h *handshake) derive() (*connectionKeys, error) {
	defer h.discard()
	if h.side != dialer && (h.side != listener || !h.sent) {
		return nil, ErrState
	}
	id, err := h.tentativeID()
	if err != nil {
		return nil, err
	}
	k := &connectionKeys{id: id, final: h.digest()}
	traffic, err := expand(h.secret, domain.PeerTrafficSecret.Prefix(),
		k.final[:], sha512.Size)
	if err != nil {
		return nil, err
	}
	defer clear(traffic)
	const size = chacha20poly1305.KeySize
	k.c2s, err = expand(traffic, domain.PeerC2SKey.Prefix(), nil, size)
	if err == nil {
		k.s2c, err = expand(traffic, domain.PeerS2CKey.Prefix(), nil, size)
	}
	if err == nil {
		k.exporter, err = expand(traffic, domain.PeerExporter.Prefix(),
			k.final[:], sha512.Size)
	}
	if err != nil {
		k.discard()
		return nil, err
	}
	return k, nil
}
