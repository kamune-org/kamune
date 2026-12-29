package broker

import (
	"crypto/hmac"
	"encoding/binary"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

// Provisional local test ceilings. Clamp authenticated wire limits
// before converting either time field to a duration.
type channelLimits struct {
	age, idle      uint64
	records, bytes uint64
}

func testLimits() channelLimits {
	return channelLimits{age: 3600, idle: 120, records: 1 << 20, bytes: 1 << 30}
}

func (l channelLimits) clamp(local channelLimits) (channelLimits, error) {
	c := testLimits()
	m := channelLimits{
		age:     min(l.age, local.age, c.age),
		idle:    min(l.idle, local.idle, c.idle),
		records: min(l.records, local.records, c.records),
		bytes:   min(l.bytes, local.bytes, c.bytes),
	}
	if m.age == 0 || m.idle == 0 || m.records == 0 || m.bytes == 0 {
		return channelLimits{}, errLimit
	}
	return m, nil
}

func (l channelLimits) wire() [32]byte {
	var body [32]byte
	for i, n := range [...]uint64{l.age, l.idle, l.records, l.bytes} {
		binary.BigEndian.PutUint64(body[i*8:], n)
	}
	return body
}

func parseLimits(body []byte) channelLimits {
	return channelLimits{
		age:     binary.BigEndian.Uint64(body[:8]),
		idle:    binary.BigEndian.Uint64(body[8:16]),
		records: binary.BigEndian.Uint64(body[16:24]),
		bytes:   binary.BigEndian.Uint64(body[24:32]),
	}
}

func (l channelLimits) live(start, active, now time.Time) bool {
	age, idle := now.Sub(start), now.Sub(active)
	return idle >= 0 && age >= idle &&
		age < time.Duration(l.age)*time.Second &&
		idle < time.Duration(l.idle)*time.Second
}

// These operations consume the single Ready key. The setup owner
// retains only cached ciphertext for retransmission.
func (p *setupPending) seal(
	confirm []byte, channel wireID, limits channelLimits,
) ([]byte, error) {
	if p.ready == nil {
		return nil, errClosed
	}
	if !hmac.Equal(confirm, p.f[:]) {
		return nil, errFinished
	}
	if channel == (wireID{}) {
		return nil, errReady
	}
	key := p.ready
	p.ready = nil
	defer clear(key[:])
	aead, err := chacha20poly1305.NewX(key[:])
	if err != nil {
		return nil, errExchange
	}
	raw := make([]byte, 38, readyLen)
	putHeader(raw, kindReady, wireID(p.f[6:headerSize]))
	copy(raw[headerSize:38], channel[:])
	plain := limits.wire()
	var nonce [chacha20poly1305.NonceSizeX]byte
	sealed := aead.Seal(nil, nonce[:], plain[:], raw)
	return append(raw, sealed...), nil
}

func (p *setupPending) open(
	packet wirePacket, local channelLimits,
) (wireID, channelLimits, error) {
	if p.ready == nil {
		return wireID{}, channelLimits{}, errClosed
	}
	if packet.kind != kindReady || packet.id != wireID(p.f[6:headerSize]) {
		return wireID{}, channelLimits{}, errFlight
	}
	key := p.ready
	p.ready = nil
	defer clear(key[:])
	aead, err := chacha20poly1305.NewX(key[:])
	if err != nil {
		return wireID{}, channelLimits{}, errExchange
	}
	var nonce [chacha20poly1305.NonceSizeX]byte
	raw := packet.raw
	plain, err := aead.Open(nil, nonce[:], raw[38:], raw[:38])
	if err != nil {
		return wireID{}, channelLimits{}, errReady
	}
	defer clear(plain)
	l, err := parseLimits(plain).clamp(local)
	if err != nil {
		return wireID{}, channelLimits{}, err
	}
	return wireID(raw[headerSize:38]), l, nil
}
