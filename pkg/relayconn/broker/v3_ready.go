package broker

import (
	"crypto/hmac"
	"encoding/binary"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

// Provisional local test ceilings. Clamp authenticated wire limits
// before converting either time field to a duration.
type v3Limits struct {
	age, idle      uint64
	records, bytes uint64
}

func capsV3() v3Limits {
	return v3Limits{age: 3600, idle: 120, records: 1 << 20, bytes: 1 << 30}
}

func (l v3Limits) clamp(local v3Limits) (v3Limits, error) {
	c := capsV3()
	m := v3Limits{
		age:     min(l.age, local.age, c.age),
		idle:    min(l.idle, local.idle, c.idle),
		records: min(l.records, local.records, c.records),
		bytes:   min(l.bytes, local.bytes, c.bytes),
	}
	if m.age == 0 || m.idle == 0 || m.records == 0 || m.bytes == 0 {
		return v3Limits{}, errV3Limit
	}
	return m, nil
}

func (l v3Limits) wire() [32]byte {
	var body [32]byte
	for i, n := range [...]uint64{l.age, l.idle, l.records, l.bytes} {
		binary.BigEndian.PutUint64(body[i*8:], n)
	}
	return body
}

func limitsV3(body []byte) v3Limits {
	return v3Limits{
		age:     binary.BigEndian.Uint64(body[:8]),
		idle:    binary.BigEndian.Uint64(body[8:16]),
		records: binary.BigEndian.Uint64(body[16:24]),
		bytes:   binary.BigEndian.Uint64(body[24:32]),
	}
}

func (l v3Limits) live(start, active, now time.Time) bool {
	age, idle := now.Sub(start), now.Sub(active)
	return idle >= 0 && age >= idle &&
		age < time.Duration(l.age)*time.Second &&
		idle < time.Duration(l.idle)*time.Second
}

// These operations consume the single Ready key. The setup owner
// retains only cached ciphertext for retransmission.
func (p *v3Pending) seal(
	confirm []byte, channel v3ID, limits v3Limits,
) ([]byte, error) {
	if p.ready == nil {
		return nil, errV3Closed
	}
	if !hmac.Equal(confirm, p.f[:]) {
		return nil, errV3Finished
	}
	if channel == (v3ID{}) {
		return nil, errV3Ready
	}
	key := p.ready
	p.ready = nil
	defer clear(key[:])
	aead, err := chacha20poly1305.NewX(key[:])
	if err != nil {
		return nil, errV3Exchange
	}
	raw := make([]byte, 38, v3ReadyLen)
	putHeaderV3(raw, v3Ready, v3ID(p.f[6:v3Header]))
	copy(raw[v3Header:38], channel[:])
	plain := limits.wire()
	var nonce [chacha20poly1305.NonceSizeX]byte
	sealed := aead.Seal(nil, nonce[:], plain[:], raw)
	return append(raw, sealed...), nil
}

func (p *v3Pending) open(
	packet v3Packet, local v3Limits,
) (v3ID, v3Limits, error) {
	if p.ready == nil {
		return v3ID{}, v3Limits{}, errV3Closed
	}
	if packet.kind != v3Ready || packet.id != v3ID(p.f[6:v3Header]) {
		return v3ID{}, v3Limits{}, errV3Flight
	}
	key := p.ready
	p.ready = nil
	defer clear(key[:])
	aead, err := chacha20poly1305.NewX(key[:])
	if err != nil {
		return v3ID{}, v3Limits{}, errV3Exchange
	}
	var nonce [chacha20poly1305.NonceSizeX]byte
	raw := packet.raw
	plain, err := aead.Open(nil, nonce[:], raw[38:], raw[:38])
	if err != nil {
		return v3ID{}, v3Limits{}, errV3Ready
	}
	defer clear(plain)
	l, err := limitsV3(plain).clamp(local)
	if err != nil {
		return v3ID{}, v3Limits{}, err
	}
	return v3ID(raw[v3Header:38]), l, nil
}
