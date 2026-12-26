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

const v3CookieSeconds = 60

func commitmentV3(hello []byte) [sha512.Size]byte {
	h := sha512.New()
	h.Write(domain.BrokerHelloCommitment.Prefix())
	h.Write([]byte{v3Version})
	h.Write(hello)
	return [sha512.Size]byte(h.Sum(nil))
}

func probeV3(id v3ID, digest [sha512.Size]byte) [v3ProbeLen]byte {
	var p [v3ProbeLen]byte
	putHeaderV3(p[:], v3Probe, id)
	p[v3Header] = v3Role
	copy(p[v3Header+1:], digest[:])
	return p
}

// A cookie key belongs to one broker service and one UTC minute.
// Empty or skipped epochs have no key. Validation never creates one.
type v3CookieKey struct {
	v3Redacted
	born   time.Time
	secret [32]byte
	epoch  int64
}

type v3Cookies struct {
	v3Redacted
	clock clock.Clock
	keys  [2]v3CookieKey
	last  int64
	mu    sync.Mutex
}

func (r *v3Cookies) close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.clock = nil
	clear(r.keys[:])
}

func (r *v3Cookies) advanceLocked() (time.Time, error) {
	if r.clock == nil {
		return time.Time{}, errV3Closed
	}
	now := r.clock.Now()
	sec := now.Unix()
	if sec < r.last {
		clear(r.keys[:])
		return time.Time{}, errV3Clock
	}
	r.last = sec
	epoch := sec / v3CookieSeconds
	for i := range r.keys {
		k := &r.keys[i]
		if k.born.IsZero() {
			continue
		}
		// A stalled UTC clock cannot keep a key alive indefinitely.
		age := now.Sub(k.born)
		if age < 0 || age >= 2*v3CookieSeconds*time.Second ||
			k.epoch < epoch-1 {
			*k = v3CookieKey{}
		}
	}
	return now, nil
}

func (k *v3CookieKey) tag(p *[v3ProbeLen]byte, b *[v3CookieLen]byte) [24]byte {
	mac := hmac.New(sha512.New, k.secret[:])
	mac.Write(domain.BrokerCookie.Prefix())
	mac.Write(p[:])
	mac.Write(b[v3Header:36]) // observed address and stamp
	return [24]byte(mac.Sum(nil))
}

// issue requires a reply reservation from the service before use.
// It creates no attempt, address entry or per-client state.
func (r *v3Cookies) issue(
	source netip.AddrPort, raw []byte,
) ([]byte, error) {
	addr, err := addressV3(source)
	if err != nil {
		return nil, err
	}
	p, err := parseV3(raw)
	if err != nil {
		return nil, err
	}
	if p.kind != v3Probe {
		return nil, errV3Flight
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	now, err := r.advanceLocked()
	if err != nil {
		return nil, err
	}
	epoch := now.Unix() / v3CookieSeconds
	k := &r.keys[epoch%2]
	if k.born.IsZero() {
		*k = v3CookieKey{born: now, epoch: epoch}
		if _, err := rand.Read(k.secret[:]); err != nil {
			*k = v3CookieKey{}
			return nil, errV3Key
		}
	}
	var b [v3CookieLen]byte
	putHeaderV3(b[:], v3Cookie, p.id)
	copy(b[v3Header:28], addr[:])
	binary.BigEndian.PutUint64(b[28:36], uint64(now.Unix()))
	tag := k.tag((*[v3ProbeLen]byte)(raw), &b)
	copy(b[36:], tag[:])
	return b[:], nil
}

// authenticate accepts a parsed ClientHello fragment only. Reconstruct
// both complete wire events before validating each individual fragment.
func (r *v3Cookies) authenticate(
	source netip.AddrPort, fragment v3Packet,
) (v3Challenge, error) {
	if fragment.kind != v3Client {
		return v3Challenge{}, errV3Flight
	}
	raw := fragment.raw
	if source != readAddressV3(raw[v3Header:]) {
		return v3Challenge{}, errV3Source
	}
	var c v3Challenge
	c.p = probeV3(fragment.id, [sha512.Size]byte(raw[v3CookieLen:]))
	putHeaderV3(c.b[:], v3Cookie, fragment.id)
	copy(c.b[v3Header:], raw[v3Header:v3CookieLen])
	r.mu.Lock()
	defer r.mu.Unlock()
	now, err := r.advanceLocked()
	if err != nil {
		return v3Challenge{}, err
	}
	sec := uint64(now.Unix())
	stamp := binary.BigEndian.Uint64(c.b[28:36])
	if stamp > sec || sec-stamp >= v3CookieSeconds {
		return v3Challenge{}, errV3Cookie
	}
	epoch := int64(stamp / v3CookieSeconds)
	k := &r.keys[epoch%2]
	if k.born.IsZero() || k.epoch != epoch {
		return v3Challenge{}, errV3Cookie
	}
	want := k.tag(&c.p, &c.b)
	if !hmac.Equal(c.b[36:], want[:]) {
		return v3Challenge{}, errV3Cookie
	}
	return c, nil
}
