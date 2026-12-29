package broker

import (
	"bytes"
	"crypto/hmac"
	"net/netip"
)

// One reservation owns one assembly. The setup owner serializes access,
// enforces its original deadline and releases the assembly on transition.
// Only a complete, committed C may reach the signing step.
type v3Assembly struct {
	v3Redacted
	source    netip.AddrPort
	body      []byte
	id        v3ID
	challenge v3Challenge
	kind      byte
	seen      byte
}

func (a *v3Assembly) reject(err error) (bool, error) {
	*a = v3Assembly{}
	return false, err
}

// Accept only the expected direction and attempt from this socket's
// remote endpoint. Errors other than a rejected assembly leave the
// reservation available for the actual flight.
func (a *v3Assembly) add(
	source netip.AddrPort, p v3Packet, cookies *v3Cookies,
) (bool, error) {
	if a.kind == 0 {
		return false, errV3Closed
	}
	if source != a.source {
		return false, errV3Source
	}
	if p.kind != a.kind || p.id != a.id {
		return false, errV3Flight
	}
	offset, total := v3SOffset, v3SLen
	switch a.kind {
	case v3Client:
		if cookies == nil {
			return false, errV3Cookie
		}
		pair, err := cookies.authenticate(source, p)
		if err != nil {
			return false, err
		}
		if a.seen == 0 {
			a.challenge = pair
		} else if a.challenge != pair {
			return a.reject(errV3Conflict)
		}
		offset, total = v3COffset, v3CLen
	case v3Server:
	default:
		return false, errV3Flight
	}
	if a.body == nil {
		a.body = make([]byte, total)
	}
	index := p.raw[offset-4]
	bit := byte(1) << index
	start := int(index) * v3Split
	dest := a.body[start:min(start+v3Split, total)]
	part := p.raw[offset:]
	if a.seen&bit != 0 {
		if !bytes.Equal(dest, part) {
			return a.reject(errV3Conflict)
		}
		return false, nil
	}
	copy(dest, part)
	a.seen |= bit
	if a.seen != (1<<p.raw[offset-3])-1 {
		return false, nil
	}
	if a.body[0] != v3Role || v3ID(a.body[1:17]) != a.id {
		return a.reject(errV3Wire)
	}
	if a.kind == v3Client {
		want := commitmentV3(a.body)
		if !hmac.Equal(want[:], a.challenge.p[v3Header+1:]) {
			return a.reject(errV3Commitment)
		}
	}
	return true, nil
}
