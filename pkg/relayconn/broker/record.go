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
	errReplay    = errors.New("broker record outside receive window")
	errTag       = errors.New("broker record authentication failed")
	errExhausted = errors.New("broker channel exhausted")
)

type replayWindow struct {
	top, seen uint64
}

// Return a proposed window only. Authentication and both usage checks
// must succeed before committing it to the channel.
func (w replayWindow) admit(seq, ceiling uint64) (replayWindow, bool) {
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

func (w replayWindow) full(ceiling uint64) bool {
	// At the sequence ceiling unseen lower positions can still arrive.
	mask := ^uint64(0) >> (64 - min(ceiling, 64))
	return w.top == ceiling && w.seen&mask == mask
}

type usage struct {
	records, bytes uint64
}

func (u *usage) fits(n int, l channelLimits) bool {
	return u.records < l.records && u.bytes < l.bytes &&
		uint64(n) <= l.bytes-u.bytes
}

func (u *usage) count(n int, l channelLimits) bool {
	u.records++
	u.bytes += uint64(n)
	return u.records == l.records || u.bytes == l.bytes
}

// The private service installs its side at Ready. Only the test driver
// can install the client side after checking the prior approval.
// Copies share one key lifetime, one receive window and both counters.
type recordState struct {
	redacted
	ch *channelState
}

type channelState struct {
	redacted
	clock         clock.Clock
	keys          *trafficKeys
	binding       *clientBinding
	start, active time.Time
	route         wireRoute
	limits        channelLimits
	tx, rx        usage
	window        replayWindow
	id            wireID
	mu            sync.Mutex
	observed      [6]byte
	client        bool
}

func (c *channelState) retire() {
	if c.binding != nil && c.binding.owner != nil {
		c.binding.owner.retire()
	}
	if c.keys != nil {
		*c.keys = trafficKeys{}
		c.keys = nil
	}
	c.window = replayWindow{}
	clear(c.observed[:])
}

func (r recordState) close() {
	if c := r.ch; c != nil {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.retire()
	}
}

func (c *channelState) check(fresh bool) error {
	_, err := c.checkedAt(fresh)
	return err
}

func (c *channelState) checkedAt(fresh bool) (time.Time, error) {
	if c.keys == nil {
		return time.Time{}, errClosed
	}
	now := c.clock.Now()
	if !c.limits.live(c.start, c.active, now) {
		c.retire()
		return time.Time{}, errExpired
	}
	if fresh {
		c.active = now
	}
	return now, nil
}

func (c *channelState) material(send bool) (*direction, byte) {
	if send == c.client {
		return &c.keys.c2s, 1
	}
	return &c.keys.s2c, 2
}

func recordNonce(d *direction, seq uint64) [chacha20poly1305.NonceSizeX]byte {
	n := d.base
	tail := binary.BigEndian.Uint64(n[16:])
	binary.BigEndian.PutUint64(n[16:], tail^seq)
	return n
}

func recordAD(
	header []byte, dir byte, final *[sha512.Size]byte,
) []byte {
	ad := append(domain.BrokerRecordAD.Prefix(), dir)
	ad = append(ad, header...)
	return append(ad, final[:]...)
}

// The private driver treats a successful handoff as a transmission.
// Loss consumes the sequence. An operation retry seals a new record.
func (r recordState) seal(route wireRoute, body []byte) ([]byte, error) {
	c := r.ch
	if c == nil {
		return nil, errClosed
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.owned() {
		return nil, errClosed
	}
	return c.sealLocked(route, body)
}

func (c *channelState) sealLocked(
	route wireRoute, body []byte,
) ([]byte, error) {
	if err := c.check(false); err != nil {
		return nil, err
	}
	if route != c.route {
		return nil, errSource
	}
	if len(body) == 0 || len(body) > maxPacket-recordOverhead {
		return nil, errWire
	}
	if !c.tx.fits(len(body), c.limits) {
		c.retire()
		return nil, errExhausted
	}
	d, dir := c.material(true)
	aead, err := chacha20poly1305.NewX(d.key[:])
	if err != nil {
		c.retire()
		return nil, errExchange
	}
	last := c.tx.count(len(body), c.limits)
	seq := c.tx.records
	raw := make([]byte, recordHeader, recordOverhead+len(body))
	putHeader(raw, kindRecord, c.id)
	binary.BigEndian.PutUint64(raw[headerSize:], seq)
	nonce := recordNonce(d, seq)
	ad := recordAD(raw, dir, &c.keys.final)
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
func (r recordState) open(route wireRoute, raw []byte) ([]byte, error) {
	c := r.ch
	if c == nil {
		return nil, errClosed
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.owned() {
		return nil, errClosed
	}
	return c.openLocked(route, raw)
}

func (c *channelState) openLocked(route wireRoute, raw []byte) ([]byte, error) {
	if err := c.check(false); err != nil {
		return nil, err
	}
	if route != c.route {
		return nil, errSource
	}
	p, err := parse(raw)
	if err != nil {
		return nil, err
	}
	if p.kind != kindRecord || p.id != c.id {
		return nil, errFlight
	}
	seq := binary.BigEndian.Uint64(raw[headerSize:recordHeader])
	window, ok := c.window.admit(seq, c.limits.records)
	if !ok {
		return nil, errReplay
	}
	d, dir := c.material(false)
	aead, err := chacha20poly1305.NewX(d.key[:])
	if err != nil {
		c.retire()
		return nil, errExchange
	}
	nonce := recordNonce(d, seq)
	ad := recordAD(raw[:recordHeader], dir, &c.keys.final)
	body, err := aead.Open(nil, nonce[:], raw[recordHeader:], ad)
	if err != nil {
		return nil, errTag
	}
	// A header or forged packet cannot retire the channel by claiming
	// more bytes than remain. Check only a fresh authenticated body.
	if !c.rx.fits(len(body), c.limits) {
		clear(body)
		c.retire()
		return nil, errExhausted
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
