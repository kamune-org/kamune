package peerstate

import (
	"crypto/sha512"
	"errors"
	"fmt"
	"log/slog"
	"math"

	"github.com/kamune-org/kamune/pkg/attest"
)

var (
	ErrPair       = errors.New("invalid peer relationship")
	ErrStale      = errors.New("stale peer operation")
	ErrGeneration = errors.New("invalid pairing generation")
	ErrCheckLimit = errors.New("peer generation checks exhausted")
	ErrRevision   = errors.New("peer relationship revision exhausted")
	ErrClearance  = errors.New("peer suspension clearance refused")
)

type Root [sha512.Size]byte

// Keep diagnostic formatting, including nested structs, opaque.
func (Root) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("[redacted]"))
}

func (Root) MarshalText() ([]byte, error) { return []byte("[redacted]"), nil }

func (Root) LogValue() slog.Value { return slog.StringValue("[redacted]") }

func ParseRoot(raw []byte) (Root, error) {
	if len(raw) != sha512.Size || Root(raw) == (Root{}) {
		return Root{}, ErrPair
	}
	return Root(raw), nil
}

// PairID is the full verified tuple. More than one contact may point
// to it. A change of either identity requires a separate relationship.
type PairID struct {
	Local, Remote attest.PublicIdentity
	Version       byte
}

func (p PairID) Valid() bool {
	return p.Version == Version && p.Local != p.Remote &&
		p.Local != (attest.PublicIdentity{}) && p.Remote != (attest.PublicIdentity{})
}

func (b Binding) Pair() PairID {
	return PairID{Local: b.Local, Remote: b.Remote, Version: b.Version}
}

// Number changes on install, replacement or revocation. Authority is
// local to that incarnation. It advances on suspension and clearance,
// including another confirmed mismatch on an already suspended pair.
// The handshake coordinator separately invalidates selected aborts.
type PairRevision struct {
	PairID
	Generation        Generation
	Number, Authority uint64
}

// Relationship is staged by value under the owner's lock. The complete
// pair and outstanding checks are protected together. Only the attempt
// numbers survive a restart. No pending pairing state belongs here.
type Relationship struct {
	live [CheckLimit]*checkLease
	PairRevision
	awaiting  [CheckLimit]bool
	Root      Root
	Attempts  uint64
	Markers   [CheckLimit]uint64
	Suspended bool
}

func (r *Relationship) Validate() error {
	if !r.Valid() {
		return ErrPair
	}
	if r.Generation == (Generation{}) {
		if *r != (Relationship{PairRevision: PairRevision{
			PairID: r.PairID, Number: r.Number,
		}}) {
			return ErrPair
		}
		return nil
	}
	if r.Root == (Root{}) || r.Number == 0 || r.Number == math.MaxUint64 ||
		r.Authority > r.Attempts || r.Suspended && r.Authority == 0 {
		return ErrPair
	}
	var previous uint64
	for i, n := range r.Markers {
		w := r.live[i]
		switch {
		case n == 0:
			if w != nil || r.awaiting[i] {
				return ErrPair
			}
		case n <= previous || n > r.Attempts || i > 0 && previous == 0 ||
			uint64(i+1) > r.Attempts-r.Authority:
			return ErrPair
		case w == nil:
			if r.awaiting[i] {
				return ErrPair
			}
		case w.attempt != n || !r.samePair(w.before) ||
			w.before.Authority > r.Authority:
			return ErrPair
		}
		previous = n
	}
	return nil
}

func (r *Relationship) samePair(before PairRevision) bool {
	return before.PairID == r.PairID && before.Number == r.Number &&
		before.Generation == r.Generation
}

// Automatic permits only the pairing part of a decision. Still require
// a current pin, session eligibility and any applicable service checks.
func (r *Relationship) Automatic(before PairRevision) bool {
	return r.PairRevision == before && r.Validate() == nil &&
		r.Generation != (Generation{}) && !r.Blocked()
}

// Fresh checks the current local generation and the authenticated
// remote field. The owner also checks live exchanges and retained
// ownership for these identities. No history is created by this check.
func (r *Relationship) Fresh(next, remote Generation) error {
	if err := r.Validate(); err != nil {
		return err
	}
	if next == (Generation{}) || next == r.Generation || next == remote {
		return ErrGeneration
	}
	return nil
}

// Install is only for a current mutually authorized and confirmed
// attempt. The caller checks the selected attempt, consent and intent.
// A nonempty local record needs a verified disagreement in Recovery.
// Retire all old dependencies in this same transaction.
func (r *Relationship) Install(
	before PairRevision, remote, next Generation, raw []byte,
) error {
	if r.PairRevision != before {
		return ErrStale
	}
	if err := r.Fresh(next, remote); err != nil {
		return err
	}
	if r.Generation != (Generation{}) &&
		(!r.Suspended || remote == r.Generation) {
		return ErrPair
	}
	if r.Number >= math.MaxUint64-1 {
		return ErrRevision
	}
	root, err := ParseRoot(raw)
	if err != nil {
		return err
	}
	defer clear(root[:])
	*r = Relationship{
		PairRevision: PairRevision{
			PairID: r.PairID, Generation: next, Number: r.Number + 1,
		},
		Root: root,
	}
	return nil
}

// Revoke does not need time, marker capacity, network access or an
// unsuspended pair. Reserve the terminal revision for this transition.
func (r *Relationship) Revoke(before PairRevision) error {
	if r.PairRevision != before {
		return ErrStale
	}
	if err := r.Validate(); err != nil {
		return err
	}
	if r.Number == math.MaxUint64 {
		return ErrRevision
	}
	*r = Relationship{PairRevision: PairRevision{
		PairID: r.PairID, Number: r.Number + 1,
	}}
	return nil
}
