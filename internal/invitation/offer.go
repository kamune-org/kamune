package invitation

import (
	"crypto/rand"
	"errors"
	"io"
	"time"
)

var (
	ErrUnavailable = errors.New("invitation unavailable")
	ErrInstance    = errors.New("cannot generate invitation instance")
)

// Offer belongs to a single serialized service owner. Copies share
// retirement and the receipt clock. It holds no routing credential.
// Resolve retransmissions against the original outcome before issuance.
type Offer struct {
	secret
	window Window
}

// Acceptance exposes the fields for an authenticated response and the
// current local cutoff. Until must never be sent to a client.
type Acceptance struct {
	secret
	Until    time.Time
	Expiry   uint64
	Instance [16]byte
}

// Issue prepares a service-owned one-time listener. Bind its deadline
// at receipt, before reading randomness. The owner must call At again
// when committing and check uniqueness against retained instances.
func Issue(
	receipt time.Time, created, expiry uint64, policy time.Duration,
	hard time.Time,
) (Offer, error) {
	l, err := (lifetime{created, expiry}).capAt(receipt, policy, hard)
	if err != nil {
		return Offer{}, err
	}
	c := &timeline{start: receipt}
	d, err := startDeadline(l, c.at(receipt))
	if err != nil {
		return Offer{}, err
	}
	id, err := freshInstance(rand.Reader)
	if err != nil {
		return Offer{}, err
	}
	d.instance = id
	return Offer{window: Window{d: d}}, nil
}

func freshInstance(source io.Reader) ([16]byte, error) {
	var id [16]byte
	if _, err := io.ReadFull(source, id[:]); err != nil || id == ([16]byte{}) {
		return [16]byte{}, ErrInstance
	}
	return id, nil
}

// At rechecks both clocks. A positive fractional interval can still
// be valid for an offer even if it cannot support a new broker lease.
func (o Offer) At(now time.Time) (Acceptance, error) {
	d := o.window.d
	if d == nil {
		return Acceptance{}, ErrUnavailable
	}
	until, err := o.window.Until(now)
	if err != nil {
		return Acceptance{}, err
	}
	return Acceptance{
		Until: until, Instance: d.instance, Expiry: d.window.expiry,
	}, nil
}

// CheckDial checks a decoded request against an existing offer. A
// caller cannot bind, shorten or invalidate the listener by sending
// mismatched fields. Only the service's own clock determines expiry.
func (o Offer) CheckDial(
	now time.Time, created, expiry uint64, id [16]byte,
) error {
	if o.window.d == nil || o.window.d.instance != id {
		return ErrUnavailable
	}
	if _, err := o.At(now); err != nil {
		return err
	}
	if !o.window.Matches(created, expiry, id) {
		return ErrAcceptance
	}
	return nil
}

// Retire ends the offer on match, withdrawal or owner loss. Keep any
// already committed delivery result separately from the live offer.
func (o Offer) Retire() {
	if d := o.window.d; d != nil {
		_ = d.fail(ErrUnavailable)
	}
}
