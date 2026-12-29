package broker

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha512"
	"encoding/binary"
	"net/netip"
	"sync"
	"time"

	"github.com/kamune-org/kamune/internal/clock"
	"github.com/kamune-org/kamune/internal/domain"
)

const cookieSeconds = 60

func commitment(hello []byte) [sha512.Size]byte {
	h := sha512.New()
	h.Write(domain.BrokerHelloCommitment.Prefix())
	h.Write([]byte{wireVersion})
	h.Write(hello)
	return [sha512.Size]byte(h.Sum(nil))
}

func encodeProbe(id wireID, digest [sha512.Size]byte) [probeLen]byte {
	var p [probeLen]byte
	putHeader(p[:], kindProbe, id)
	p[headerSize] = brokerRole
	copy(p[headerSize+1:], digest[:])
	return p
}

// A cookie key belongs to one broker service and one UTC minute.
// Empty or skipped epochs have no key. Validation never creates one.
type cookieKey struct {
	redacted
	born   time.Time
	secret [32]byte
	epoch  int64
}

type cookieKeys struct {
	redacted
	clock clock.Clock
	keys  [2]cookieKey
	last  int64
	mu    sync.Mutex
}

func (r *cookieKeys) close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.clock = nil
	clear(r.keys[:])
}

func (r *cookieKeys) advanceLocked() (time.Time, error) {
	if r.clock == nil {
		return time.Time{}, errClosed
	}
	now := r.clock.Now()
	sec := now.Unix()
	if sec < r.last {
		clear(r.keys[:])
		return time.Time{}, errClock
	}
	r.last = sec
	epoch := sec / cookieSeconds
	for i := range r.keys {
		k := &r.keys[i]
		if k.born.IsZero() {
			continue
		}
		// A stalled UTC clock cannot keep a key alive indefinitely.
		age := now.Sub(k.born)
		if age < 0 || age >= 2*cookieSeconds*time.Second ||
			k.epoch < epoch-1 {
			*k = cookieKey{}
		}
	}
	return now, nil
}

func (k *cookieKey) tag(p *[probeLen]byte, b *[cookieLen]byte) [24]byte {
	mac := hmac.New(sha512.New, k.secret[:])
	mac.Write(domain.BrokerCookie.Prefix())
	mac.Write(p[:])
	mac.Write(b[headerSize:36]) // observed address and stamp
	return [24]byte(mac.Sum(nil))
}

// issue requires a reply reservation from the service before use.
// It creates no attempt, address entry or per-client state.
func (r *cookieKeys) issue(
	source netip.AddrPort, raw []byte,
) ([]byte, error) {
	addr, err := address(source)
	if err != nil {
		return nil, err
	}
	p, err := parse(raw)
	if err != nil {
		return nil, err
	}
	if p.kind != kindProbe {
		return nil, errFlight
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	now, err := r.advanceLocked()
	if err != nil {
		return nil, err
	}
	epoch := now.Unix() / cookieSeconds
	k := &r.keys[epoch%2]
	if k.born.IsZero() {
		*k = cookieKey{born: now, epoch: epoch}
		if _, err := rand.Read(k.secret[:]); err != nil {
			*k = cookieKey{}
			return nil, errKey
		}
	}
	var b [cookieLen]byte
	putHeader(b[:], kindCookie, p.id)
	copy(b[headerSize:28], addr[:])
	binary.BigEndian.PutUint64(b[28:36], uint64(now.Unix()))
	tag := k.tag((*[probeLen]byte)(raw), &b)
	copy(b[36:], tag[:])
	return b[:], nil
}

// authenticate accepts a parsed ClientHello fragment only. Reconstruct
// both complete wire events before validating each individual fragment.
func (r *cookieKeys) authenticate(
	source netip.AddrPort, fragment wirePacket,
) (setupChallenge, error) {
	if fragment.kind != kindClient {
		return setupChallenge{}, errFlight
	}
	raw := fragment.raw
	if source != readAddress(raw[headerSize:]) {
		return setupChallenge{}, errSource
	}
	var c setupChallenge
	c.p = encodeProbe(fragment.id, [sha512.Size]byte(raw[cookieLen:]))
	putHeader(c.b[:], kindCookie, fragment.id)
	copy(c.b[headerSize:], raw[headerSize:cookieLen])
	r.mu.Lock()
	defer r.mu.Unlock()
	now, err := r.advanceLocked()
	if err != nil {
		return setupChallenge{}, err
	}
	sec := uint64(now.Unix())
	stamp := binary.BigEndian.Uint64(c.b[28:36])
	if stamp > sec || sec-stamp >= cookieSeconds {
		return setupChallenge{}, errCookie
	}
	epoch := int64(stamp / cookieSeconds)
	k := &r.keys[epoch%2]
	if k.born.IsZero() || k.epoch != epoch {
		return setupChallenge{}, errCookie
	}
	want := k.tag(&c.p, &c.b)
	if !hmac.Equal(c.b[36:], want[:]) {
		return setupChallenge{}, errCookie
	}
	return c, nil
}
