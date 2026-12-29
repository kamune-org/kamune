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
	nonceLen      = chacha20poly1305.NonceSizeX
	v3RecordLimit = 1 << 30
	v3ByteLimit   = 1 << 40
	v3Tag         = chacha20poly1305.Overhead

	// RFC009 §7 protobuf maxima plus the tag, with both TTLs and
	// the largest encodable unsigned timestamps where applicable.
	v3RegisterLimit = 80 + v3Tag
	v3ReplyLimit    = 79 + v3Tag
)

var (
	errV3Closed = errors.New("relay leg closed")
	errV3Limit  = errors.New("relay traffic key exhausted")
	errV3Order  = errors.New("relay record out of order")
	errV3Tag    = errors.New("relay record authentication failed")
)

// A record operation authenticates bytes only. The test driver owns the
// transition from the hellos. No live promotion to registration or data
// traffic is permitted without the independent trust and schema gates.
type v3Records struct {
	v3Redacted
	leg *v3Leg
}

// Transfer provisional traffic material once. Registration still
// requires a separate proof of trust and a verified record-zero reply.
func takeRecordsV3(
	p *v3Provisional, client bool, carrier v3Carrier,
) (v3Records, error) {
	if p == nil {
		return v3Records{}, errV3Consumed
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.keys == nil {
		return v3Records{}, errV3Consumed
	}
	l := &v3Leg{
		carrier: carrier, keys: p.keys, ceiling: math.MaxUint16, client: client,
	}
	p.keys = nil
	return v3Records{leg: l}, nil
}

type v3Leg struct {
	v3Redacted
	carrier  v3Carrier
	keys     *v3Traffic
	c2s, s2c v3Usage
	ceiling  int
	// Each I/O direction has a single owner. mu protects the keys,
	// counters and phase. Neither close nor failure waits for I/O
	// ownership, and no network operation holds mu.
	mu, writes, reads sync.Mutex
	client            bool
	registered        bool
}

type v3Usage struct {
	seq  uint64
	used uint64
}

type v3Step struct {
	usage     *v3Usage
	material  *v3Direction
	bounds    v3Bounds
	direction byte
}

// nextLocked limits the first frame independently of application data.
// Reaching sequence one never authorizes normal traffic by itself.
func (l *v3Leg) nextLocked(send bool) (v3Step, error) {
	if l.keys == nil {
		return v3Step{}, errV3Closed
	}
	var step v3Step
	first := v3RegisterLimit
	if send == l.client {
		step.usage, step.material, step.direction = &l.c2s, &l.keys.c2s, 1
	} else {
		step.usage, step.material, step.direction = &l.s2c, &l.keys.s2c, 2
		first = v3ReplyLimit
	}
	n := step.usage
	maximum := min(l.ceiling, math.MaxUint16)
	if !l.registered {
		if n.seq != 0 || step.direction == 2 && l.c2s.seq != 1 {
			return v3Step{}, errV3Order
		}
		maximum = min(maximum, first)
	}
	if n.seq >= v3RecordLimit || n.used >= v3ByteLimit {
		return v3Step{}, errV3Limit
	}
	step.bounds = v3Bounds{min: v3Tag + 1, max: maximum}
	return step, nil
}

func recordADV3(
	final *[sha512.Size]byte, direction byte, seq uint64,
) []byte {
	ad := append(domain.RelayRecordAD.Prefix(), 'K', 'R', 3, 1, direction)
	ad = binary.BigEndian.AppendUint64(ad, seq)
	return append(ad, final[:]...)
}

// protectLocked consumes a send sequence before sealing. For receives,
// advance only after a successful open. The caller retires on any error.
func (l *v3Leg) protectLocked(
	step v3Step, raw []byte, seal bool,
) ([]byte, error) {
	n := step.usage
	size := len(raw)
	if !seal {
		size -= v3Tag
	}
	if size <= 0 || uint64(size) > v3ByteLimit-n.used {
		return nil, errV3Limit
	}
	aead, err := chacha20poly1305.NewX(step.material.key[:])
	if err != nil {
		return nil, errV3Exchange
	}
	ad := recordADV3(&l.keys.final, step.direction, n.seq)
	var nonce [nonceLen]byte
	nonceAt(&nonce, step.material.base, n.seq)
	if seal {
		n.seq++
		n.used += uint64(size)
		return aead.Seal(nil, nonce[:], raw, ad), nil
	}
	plain, err := aead.Open(nil, nonce[:], raw, ad)
	if err != nil {
		return nil, errV3Tag
	}
	n.seq++
	n.used += uint64(size)
	return plain, nil
}

func (r v3Records) send(ctx context.Context, plain []byte) error {
	l := r.leg
	if l == nil {
		return errV3Closed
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
	if len(plain) == 0 || len(plain) > step.bounds.max-v3Tag {
		l.mu.Unlock()
		return errV3Framing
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
		return errV3Closed
	}
	return nil
}

func (r v3Records) receive(ctx context.Context) ([]byte, error) {
	l := r.leg
	if l == nil {
		return nil, errV3Closed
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
		return nil, errV3Closed
	}
	if !step.bounds.fits(len(raw)) {
		l.retireAndUnlock()
		return nil, errV3Framing
	}
	plain, err := l.protectLocked(step, raw, false)
	if err != nil {
		l.retireAndUnlock()
		return nil, err
	}
	l.mu.Unlock()
	return plain, nil
}

func (r v3Records) close() {
	if l := r.leg; l != nil {
		l.mu.Lock()
		l.retireAndUnlock()
	}
}

func (l *v3Leg) retireAndUnlock() {
	if l.keys == nil {
		l.mu.Unlock()
		return
	}
	*l.keys = v3Traffic{}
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
