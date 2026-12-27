package invitation

import "time"

// Attempt identifies one local use of an invitation, including when
// two independent imports carry identical bytes. Compare with ==.
// It has no token, clock, owner or wire representation. A nonzero-sized
// allocation keeps distinct live attempts distinct across copies.
type Attempt struct {
	secret
	mark *byte
}

func newAttempt() Attempt {
	return Attempt{mark: new(byte)}
}

// Window shares one invitation deadline across a serialized owner's
// operations. Copies never fork its elapsed budget or acceptance.
// The zero value has no invitation. No token or authority is carried.
type Window struct {
	secret
	d *deadline
}

// StartWindow starts the issuer's clock at creation. Imported links
// use the deadline already bound by parseLink. Never start another
// clock on a retry, a new transport or a service reply.
func StartWindow(at time.Time, created, expiry uint64) (Window, error) {
	c := &timeline{start: at}
	d, err := startDeadline(lifetime{created, expiry}, c.at(at))
	if err != nil {
		return Window{}, err
	}
	return Window{d: d}, nil
}

// Matches checks the initial request against the local scope. The
// issuer starts unbound and a dial must match its imported instance.
func (w Window) Matches(created, expiry uint64, id [16]byte) bool {
	return w.d != nil && w.d.failed == nil && w.d.instance == id &&
		w.d.window == (lifetime{created, expiry})
}

// Until checks both clocks at the owner's transition time. Recheck on
// every transition even when a previously returned cutoff is later.
func (w Window) Until(at time.Time) (time.Time, error) {
	if w.d == nil {
		return time.Time{}, ErrLifetime
	}
	if err := w.d.check(w.d.last.source.at(at)); err != nil {
		return time.Time{}, err
	}
	return at.Add(w.d.remaining), nil
}

// Bind applies an authenticated service acceptance to the original
// clock. Only the first binding can shorten it.
func (w Window) Bind(at time.Time, id [16]byte, expiry uint64) error {
	if w.d == nil {
		return ErrLifetime
	}
	return w.d.bind(w.d.last.source.at(at), id, expiry)
}
