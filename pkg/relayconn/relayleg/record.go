package relayleg

import (
	"context"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"math"
	"sync"

	"golang.org/x/crypto/chacha20poly1305"

	"github.com/kamune-org/kamune/internal/domain"
)

const (
	nonceLen    = chacha20poly1305.NonceSizeX
	recordLimit = 1 << 30
	byteLimit   = 1 << 40
	tagSize     = chacha20poly1305.Overhead

	// RFC009 §7 protobuf maxima plus the tag, with both TTLs and
	// the largest encodable unsigned timestamps where applicable.
	registerLimit = 80 + tagSize
	replyLimit    = 79 + tagSize
)

var (
	errClosed = errors.New("relay leg closed")
	errLimit  = errors.New("relay traffic key exhausted")
	errOrder  = errors.New("relay record out of order")
	errTag    = errors.New("relay record authentication failed")
)

// A record operation authenticates bytes only. The test driver owns the
// transition from the hellos. No live promotion to registration or data
// traffic is permitted without the independent trust and schema gates.
type recordState struct {
	redacted
	leg *relayLeg
}

// Transfer provisional traffic material once. Registration still
// requires a separate proof of trust and a verified record-zero reply.
func takeRecords(
	p *provisional, client bool, carrier frameCarrier,
) (recordState, error) {
	if p == nil {
		return recordState{}, errConsumed
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.keys == nil {
		return recordState{}, errConsumed
	}
	l := &relayLeg{
		carrier: carrier, keys: p.keys, ceiling: math.MaxUint16, client: client,
	}
	p.keys = nil
	return recordState{leg: l}, nil
}

type relayLeg struct {
	redacted
	carrier  frameCarrier
	keys     *trafficKeys
	c2s, s2c keyUsage
	ceiling  int
	// Each I/O direction has a single owner. mu protects the keys,
	// counters and phase. Neither close nor failure waits for I/O
	// ownership, and no network operation holds mu.
	mu, writes, reads sync.Mutex
	client            bool
	registered        bool
}

type keyUsage struct {
	seq  uint64
	used uint64
}

type trafficStep struct {
	usage     *keyUsage
	material  *trafficDirection
	bounds    frameBounds
	direction byte
}

// nextLocked limits the first frame independently of application data.
// Reaching sequence one never authorizes normal traffic by itself.
func (l *relayLeg) nextLocked(send bool) (trafficStep, error) {
	if l.keys == nil {
		return trafficStep{}, errClosed
	}
	var step trafficStep
	first := registerLimit
	if send == l.client {
		step.usage, step.material, step.direction = &l.c2s, &l.keys.c2s, 1
	} else {
		step.usage, step.material, step.direction = &l.s2c, &l.keys.s2c, 2
		first = replyLimit
	}
	n := step.usage
	maximum := min(l.ceiling, math.MaxUint16)
	if !l.registered {
		if n.seq != 0 || step.direction == 2 && l.c2s.seq != 1 {
			return trafficStep{}, errOrder
		}
		maximum = min(maximum, first)
	}
	if n.seq >= recordLimit || n.used >= byteLimit {
		return trafficStep{}, errLimit
	}
	step.bounds = frameBounds{min: tagSize + 1, max: maximum}
	return step, nil
}

func recordAD(
	final *[sha512.Size]byte, direction byte, seq uint64,
) []byte {
	ad := append(domain.RelayRecordAD.Prefix(), 'K', 'R', 3, 1, direction)
	ad = binary.BigEndian.AppendUint64(ad, seq)
	return append(ad, final[:]...)
}

// protectLocked consumes a send sequence before sealing. For receives,
// advance only after a successful open. The caller retires on any error.
func (l *relayLeg) protectLocked(
	step trafficStep, raw []byte, seal bool,
) ([]byte, error) {
	n := step.usage
	size := len(raw)
	if !seal {
		size -= tagSize
	}
	if size <= 0 || uint64(size) > byteLimit-n.used {
		return nil, errLimit
	}
	aead, err := chacha20poly1305.NewX(step.material.key[:])
	if err != nil {
		return nil, errExchange
	}
	ad := recordAD(&l.keys.final, step.direction, n.seq)
	var nonce [nonceLen]byte
	nonceAt(&nonce, step.material.base, n.seq)
	if seal {
		n.seq++
		n.used += uint64(size)
		return aead.Seal(nil, nonce[:], raw, ad), nil
	}
	plain, err := aead.Open(nil, nonce[:], raw, ad)
	if err != nil {
		return nil, errTag
	}
	n.seq++
	n.used += uint64(size)
	return plain, nil
}

func (r recordState) send(ctx context.Context, plain []byte) error {
	l := r.leg
	if l == nil {
		return errClosed
	}
	l.writes.Lock()
	defer l.writes.Unlock()
	l.mu.Lock()
	step, err := l.nextLocked(true)
	if err != nil {
		l.retireAndUnlock()
		return err
	}
	// A local size rejection before sealing is the one recoverable error.
	if len(plain) == 0 || len(plain) > step.bounds.max-tagSize {
		l.mu.Unlock()
		return errFraming
	}
	if err := ctx.Err(); err != nil {
		l.retireAndUnlock()
		return err
	}
	sealed, err := l.protectLocked(step, plain, true)
	if err != nil {
		l.retireAndUnlock()
		return err
	}
	l.mu.Unlock()

	if err := l.carrier.write(ctx, sealed); err != nil {
		r.close()
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.keys == nil {
		return errClosed
	}
	return nil
}

func (r recordState) receive(ctx context.Context) ([]byte, error) {
	l := r.leg
	if l == nil {
		return nil, errClosed
	}
	l.reads.Lock()
	defer l.reads.Unlock()
	l.mu.Lock()
	step, err := l.nextLocked(false)
	if err != nil {
		l.retireAndUnlock()
		return nil, err
	}
	l.mu.Unlock()

	raw, err := l.carrier.read(ctx, step.bounds)
	if err != nil {
		r.close()
		return nil, err
	}
	l.mu.Lock()
	if l.keys == nil {
		l.mu.Unlock()
		return nil, errClosed
	}
	if !step.bounds.fits(len(raw)) {
		l.retireAndUnlock()
		return nil, errFraming
	}
	plain, err := l.protectLocked(step, raw, false)
	if err != nil {
		l.retireAndUnlock()
		return nil, err
	}
	l.mu.Unlock()
	return plain, nil
}

func (r recordState) close() {
	if l := r.leg; l != nil {
		l.mu.Lock()
		l.retireAndUnlock()
	}
}

func (l *relayLeg) retireAndUnlock() {
	if l.keys == nil {
		l.mu.Unlock()
		return
	}
	*l.keys = trafficKeys{}
	l.keys = nil
	l.mu.Unlock()
	l.carrier.abort()
}

// nonceAt writes iv XOR (16 zero bytes || uint64be(seq)).
func nonceAt(dst *[nonceLen]byte, iv [nonceLen]byte, seq uint64) {
	*dst = iv
	off := nonceLen - 8
	x := binary.BigEndian.Uint64(dst[off:]) ^ seq
	binary.BigEndian.PutUint64(dst[off:], x)
}
