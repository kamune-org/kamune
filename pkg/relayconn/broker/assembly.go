package broker

import (
	"bytes"
	"crypto/hmac"
	"net/netip"
)

// One reservation owns one assembly. The setup owner serializes access,
// enforces its original deadline and releases the assembly on transition.
// Only a complete, committed C may reach the signing step.
type assembly struct {
	redacted
	source    netip.AddrPort
	body      []byte
	id        wireID
	challenge setupChallenge
	kind      byte
	seen      byte
}

func (a *assembly) reject(err error) (bool, error) {
	*a = assembly{}
	return false, err
}

// Accept only the expected direction and attempt from this socket's
// remote endpoint. Errors other than a rejected assembly leave the
// reservation available for the actual flight.
func (a *assembly) add(
	source netip.AddrPort, p wirePacket, cookies *cookieKeys,
) (bool, error) {
	if a.kind == 0 {
		return false, errClosed
	}
	if source != a.source {
		return false, errSource
	}
	if p.kind != a.kind || p.id != a.id {
		return false, errFlight
	}
	offset, total := serverOffset, serverLen
	switch a.kind {
	case kindClient:
		if cookies == nil {
			return false, errCookie
		}
		pair, err := cookies.authenticate(source, p)
		if err != nil {
			return false, err
		}
		if a.seen == 0 {
			a.challenge = pair
		} else if a.challenge != pair {
			return a.reject(errConflict)
		}
		offset, total = clientOffset, clientLen
	case kindServer:
	default:
		return false, errFlight
	}
	if a.body == nil {
		a.body = make([]byte, total)
	}
	index := p.raw[offset-4]
	bit := byte(1) << index
	start := int(index) * split
	dest := a.body[start:min(start+split, total)]
	part := p.raw[offset:]
	if a.seen&bit != 0 {
		if !bytes.Equal(dest, part) {
			return a.reject(errConflict)
		}
		return false, nil
	}
	copy(dest, part)
	a.seen |= bit
	if a.seen != (1<<p.raw[offset-3])-1 {
		return false, nil
	}
	if a.body[0] != brokerRole || wireID(a.body[1:17]) != a.id {
		return a.reject(errWire)
	}
	if a.kind == kindClient {
		want := commitment(a.body)
		if !hmac.Equal(want[:], a.challenge.p[headerSize+1:]) {
			return a.reject(errCommitment)
		}
	}
	return true, nil
}
