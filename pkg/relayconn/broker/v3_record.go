package broker

import (
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"

	"github.com/kamune-org/kamune/internal/clock"
	"github.com/kamune-org/kamune/internal/domain"
)

var (
	errV3Replay    = errors.New("broker record outside receive window")
	errV3Tag       = errors.New("broker record authentication failed")
	errV3Exhausted = errors.New("broker channel exhausted")
)

type v3Window struct {
	top, seen uint64
}

// Return a proposed window only. Authentication and both usage checks
// must succeed before committing it to the channel.
func (w v3Window) admit(seq, ceiling uint64) (v3Window, bool) {
	if seq == 0 || seq > ceiling {
		return w, false
	}
	if seq > w.top {
		w.seen = w.seen<<(seq-w.top) | 1
		w.top = seq
		return w, true
	}
	delta := w.top - seq
	if delta >= 64 || w.seen&(1<<delta) != 0 {
		return w, false
	}
	w.seen |= 1 << delta
	return w, true
}

func (w v3Window) full(ceiling uint64) bool {
	// At the sequence ceiling unseen lower positions can still arrive.
	mask := ^uint64(0) >> (64 - min(ceiling, 64))
	return w.top == ceiling && w.seen&mask == mask
}

type v3Usage struct {
	records, bytes uint64
}

func (u *v3Usage) fits(n int, l v3Limits) bool {
	return u.records < l.records && u.bytes < l.bytes &&
		uint64(n) <= l.bytes-u.bytes
}

func (u *v3Usage) count(n int, l v3Limits) bool {
	u.records++
	u.bytes += uint64(n)
	return u.records == l.records || u.bytes == l.bytes
}

// The private service installs its side at Ready. Only the test driver
// can install the client side after checking the prior approval.
// Copies share one key lifetime, one receive window and both counters.
type v3Records struct {
	v3Redacted
	ch *v3Channel
}

type v3Channel struct {
	v3Redacted
	clock         clock.Clock
	keys          *v3Traffic
	binding       *v3ClientBinding
	start, active time.Time
	route         v3Route
	limits        v3Limits
	tx, rx        v3Usage
	window        v3Window
	id            v3ID
	mu            sync.Mutex
	observed      [6]byte
	client        bool
}

func (c *v3Channel) retire() {
	if c.binding != nil && c.binding.owner != nil {
		c.binding.owner.retire()
	}
	if c.keys != nil {
		*c.keys = v3Traffic{}
		c.keys = nil
	}
	c.window = v3Window{}
	clear(c.observed[:])
}

func (r v3Records) close() {
	if c := r.ch; c != nil {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.retire()
	}
}

func (c *v3Channel) check(fresh bool) error {
	_, err := c.checkedAt(fresh)
	return err
}

func (c *v3Channel) checkedAt(fresh bool) (time.Time, error) {
	if c.keys == nil {
		return time.Time{}, errV3Closed
	}
	now := c.clock.Now()
	if !c.limits.live(c.start, c.active, now) {
		c.retire()
		return time.Time{}, errV3Expired
	}
	if fresh {
		c.active = now
	}
	return now, nil
}

func (c *v3Channel) material(send bool) (*v3Direction, byte) {
	if send == c.client {
		return &c.keys.c2s, 1
	}
	return &c.keys.s2c, 2
}

func nonceV3(d *v3Direction, seq uint64) [chacha20poly1305.NonceSizeX]byte {
	n := d.base
	tail := binary.BigEndian.Uint64(n[16:])
	binary.BigEndian.PutUint64(n[16:], tail^seq)
	return n
}

func recordADV3(
	header []byte, dir byte, final *[sha512.Size]byte,
) []byte {
	ad := append(domain.BrokerRecordAD.Prefix(), dir)
	ad = append(ad, header...)
	return append(ad, final[:]...)
}

// The private driver treats a successful handoff as a transmission.
// Loss consumes the sequence. An operation retry seals a new record.
func (r v3Records) seal(route v3Route, body []byte) ([]byte, error) {
	c := r.ch
	if c == nil {
		return nil, errV3Closed
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.owned() {
		return nil, errV3Closed
	}
	return c.sealLocked(route, body)
}

func (c *v3Channel) sealLocked(route v3Route, body []byte) ([]byte, error) {
	if err := c.check(false); err != nil {
		return nil, err
	}
	if route != c.route {
		return nil, errV3Source
	}
	if len(body) == 0 || len(body) > v3MaxPacket-v3RecordCost {
		return nil, errV3Wire
	}
	if !c.tx.fits(len(body), c.limits) {
		c.retire()
		return nil, errV3Exhausted
	}
	d, dir := c.material(true)
	aead, err := chacha20poly1305.NewX(d.key[:])
	if err != nil {
		c.retire()
		return nil, errV3Exchange
	}
	last := c.tx.count(len(body), c.limits)
	seq := c.tx.records
	raw := make([]byte, v3RecordHeader, v3RecordCost+len(body))
	putHeaderV3(raw, v3Record, c.id)
	binary.BigEndian.PutUint64(raw[v3Header:], seq)
	nonce := nonceV3(d, seq)
	ad := recordADV3(raw, dir, &c.keys.final)
	raw = aead.Seal(raw, nonce[:], body, ad)
	if err := c.check(true); err != nil {
		return nil, err
	}
	if last {
		c.retire()
	}
	return raw, nil
}

// A successful open authenticates one opaque record. Its replay bit
// and budget are consumed even if the contained operation is rejected.
func (r v3Records) open(route v3Route, raw []byte) ([]byte, error) {
	c := r.ch
	if c == nil {
		return nil, errV3Closed
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.owned() {
		return nil, errV3Closed
	}
	return c.openLocked(route, raw)
}

func (c *v3Channel) openLocked(route v3Route, raw []byte) ([]byte, error) {
	if err := c.check(false); err != nil {
		return nil, err
	}
	if route != c.route {
		return nil, errV3Source
	}
	p, err := parseV3(raw)
	if err != nil {
		return nil, err
	}
	if p.kind != v3Record || p.id != c.id {
		return nil, errV3Flight
	}
	seq := binary.BigEndian.Uint64(raw[v3Header:v3RecordHeader])
	window, ok := c.window.admit(seq, c.limits.records)
	if !ok {
		return nil, errV3Replay
	}
	d, dir := c.material(false)
	aead, err := chacha20poly1305.NewX(d.key[:])
	if err != nil {
		c.retire()
		return nil, errV3Exchange
	}
	nonce := nonceV3(d, seq)
	ad := recordADV3(raw[:v3RecordHeader], dir, &c.keys.final)
	body, err := aead.Open(nil, nonce[:], raw[v3RecordHeader:], ad)
	if err != nil {
		return nil, errV3Tag
	}
	// A header or forged packet cannot retire the channel by claiming
	// more bytes than remain. Check only a fresh authenticated body.
	if !c.rx.fits(len(body), c.limits) {
		clear(body)
		c.retire()
		return nil, errV3Exhausted
	}
	if err := c.check(true); err != nil {
		clear(body)
		return nil, err
	}
	c.window = window
	if c.rx.count(len(body), c.limits) || window.full(c.limits.records) {
		c.retire()
	}
	return body, nil
}
