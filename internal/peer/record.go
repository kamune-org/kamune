package peer

import (
	"bytes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"time"

	"golang.org/x/crypto/chacha20poly1305"

	"github.com/kamune-org/kamune/internal/box/pb"
	"github.com/kamune-org/kamune/internal/domain"
	"github.com/kamune-org/kamune/internal/peercred"
	"github.com/kamune-org/kamune/pkg/attest"
)

// RFC007 provisional directional budgets. Charge the padded plaintext,
// including control records, independently in each direction.
const (
	c2s        byte = 1
	s2c        byte = 2
	maxRecords      = 1 << 30
	maxBytes        = 1 << 40
	maxRecord       = maxPlaintext + chacha20poly1305.Overhead
)

var (
	ErrRecordLimit = errors.New("peer traffic key exhausted")
	ErrRecordAuth  = errors.New("peer record authentication failed")
)

// One direction belongs to one connection. Its owner serializes all
// operations on it, including delivery to or from the carrier.
type direction struct {
	aead  cipher.AEAD
	id    sessionID
	count uint64
	used  uint64
	code  byte
}

func recordLength(n int) bool {
	return n <= maxRecord && allowedSize(n-chacha20poly1305.Overhead)
}

func newDirection(id sessionID, code byte, key []byte) (*direction, error) {
	if !id.valid() || code != c2s && code != s2c {
		return nil, ErrState
	}
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	return &direction{aead: aead, id: id, code: code}, nil
}

func (d *direction) next(size int) (uint64, error) {
	if d.aead == nil {
		return 0, ErrState
	}
	if !allowedSize(size) {
		return 0, ErrEnvelope
	}
	if d.count >= maxRecords || d.used > maxBytes-uint64(size) {
		return 0, ErrRecordLimit
	}
	return d.count + 1, nil
}

func recordNonce(sequence uint64) [chacha20poly1305.NonceSizeX]byte {
	var nonce [chacha20poly1305.NonceSizeX]byte
	binary.BigEndian.PutUint64(nonce[16:], sequence)
	return nonce
}

func (d *direction) ad(sequence uint64) []byte {
	ad := append(domain.PeerRecordAD.Prefix(), version)
	ad = append(ad, d.id...)
	return binary.BigEndian.AppendUint64(append(ad, d.code), sequence)
}

func (d *direction) prepare(
	key peercred.Key, route pb.Route, data []byte, now time.Time,
) ([]byte, error) {
	if err := validateControl(route, data); err != nil {
		return nil, err
	}
	if _, err := d.next(buckets[0]); err != nil {
		return nil, err
	}
	var id [16]byte
	if _, err := io.ReadFull(rand.Reader, id[:]); err != nil {
		return nil, err
	}
	meta, err := encodeMetadata(id, now, d.count+1, route)
	if err != nil {
		return nil, err
	}
	return envelope(key, meta, data)
}

// Seal exactly once. The connection owner must retire both directions
// on any subsequent write failure. No nonce or counter is transmitted.
func (d *direction) seal(plain []byte) ([]byte, error) {
	n, err := d.next(len(plain))
	if err != nil {
		return nil, err
	}
	nonce := recordNonce(n)
	d.count = n
	d.used += uint64(len(plain))
	return d.aead.Seal(nil, nonce[:], plain, d.ad(n)), nil
}

// signedMessage is an optional copy for accepted chat only. It contains
// public verification material and the original signed bytes. Nothing
// here establishes trust in the signer or delivery of a message.
type signedMessage struct {
	signer    attest.PublicIdentity
	context   []byte
	metadata  []byte
	data      []byte
	signature []byte
}

type record struct {
	metadata  *pb.Metadata
	signed    *signedMessage
	extension *extension
	pair      *pairStep
	data      []byte
}

// Only authenticated plaintext is decoded. A failed outer check is
// terminal for the entire connection, with no sequence advancement.
func (d *direction) open(
	id attest.PublicIdentity, wire []byte, evidence bool,
) (record, error) {
	size := len(wire) - chacha20poly1305.Overhead
	n, err := d.next(size)
	if err != nil {
		return record{}, err
	}
	nonce := recordNonce(n)
	plain, err := d.aead.Open(nil, nonce[:], wire, d.ad(n))
	if err != nil {
		return record{}, ErrRecordAuth
	}
	defer clear(plain)
	m, body, err := verifyEnvelope(id, plain, n)
	if err != nil {
		return record{}, err
	}
	d.count = n
	d.used += uint64(size)
	r := record{metadata: m, data: bytes.Clone(body.Data)}
	if evidence && m.Route == chat {
		r.signed = &signedMessage{
			signer: id, context: domain.PeerFrameSign.Prefix(),
			metadata: bytes.Clone(body.Metadata), data: bytes.Clone(body.Data),
			signature: bytes.Clone(body.Signature),
		}
	}
	return r, nil
}
