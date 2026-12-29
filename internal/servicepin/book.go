// Package servicepin models the private shared deployment pin table.
// It grants no service rights. Its owner must separately authorize the
// exact transition and recheck the store lifetime, identity, role and
// constraints at the RFC009 or RFC011 commit point.
package servicepin

import (
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math"

	"github.com/kamune-org/kamune/internal/serviceaddr"
	"github.com/kamune-org/kamune/pkg/attest"
)

// Provisional limits for the deployment table in each profile.
const (
	InstallationLimit = 16
	EndpointLimit     = 32
)

var (
	ErrTable    = errors.New("invalid deployment pin table")
	ErrChanged  = errors.New("deployment pin or association changed")
	ErrCapacity = errors.New("deployment pin table full")
	ErrRevision = errors.New("deployment pin revision exhausted")
)

type redacted struct{}

func (redacted) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("[redacted]"))
}

func (redacted) MarshalText() ([]byte, error) {
	return []byte("[redacted]"), nil
}

func (redacted) LogValue() slog.Value {
	return slog.StringValue("[redacted]")
}

// Installation is an opaque, local selection. Never derive it from
// an endpoint or a service identifier. A reference survives a change
// of pin. Neither a reference nor its endpoints enable either role.
type Installation [16]byte

func NewInstallation() (Installation, error) {
	var ref Installation
	if _, err := rand.Read(ref[:]); err != nil || ref == (Installation{}) {
		return Installation{}, ErrTable
	}
	return ref, nil
}

type pin struct {
	identity attest.PublicIdentity
	number   uint64
}

// Book is immutable. An invalid or missing table is never an empty one.
type Book struct {
	redacted
	pins map[Installation]pin
	keys map[serviceaddr.Key]Installation
}

func New() Book {
	return Book{
		pins: make(map[Installation]pin),
		keys: make(map[serviceaddr.Key]Installation),
	}
}

// Snapshot is a value precondition only. Bind it separately to the
// store, exact approval, role and fresh attempt. An absent association
// for a selected installation does not imply absence of its pin.
type Snapshot struct {
	redacted
	key        serviceaddr.Key
	pin        pin
	ref        Installation
	associated bool
}

func (s Snapshot) Key() serviceaddr.Key            { return s.key }
func (s Snapshot) Installation() Installation      { return s.ref }
func (s Snapshot) Identity() attest.PublicIdentity { return s.pin.identity }
func (s Snapshot) Number() uint64                  { return s.pin.number }
func (s Snapshot) Associated() bool                { return s.associated }

// Lookup returns a zero reference only for an unassociated endpoint.
func (b Book) Lookup(key serviceaddr.Key) (Installation, error) {
	if b.pins == nil || b.keys == nil || key == (serviceaddr.Key{}) {
		return Installation{}, ErrTable
	}
	return b.keys[key], nil
}

func (b Book) Snapshot(
	ref Installation, key serviceaddr.Key,
) (Snapshot, error) {
	current, err := b.Lookup(key)
	if err != nil || ref == (Installation{}) {
		return Snapshot{}, ErrTable
	}
	if current != (Installation{}) && current != ref {
		return Snapshot{}, ErrChanged
	}
	return Snapshot{
		ref: ref, key: key, pin: b.pins[ref], associated: current == ref,
	}, nil
}

type Action byte

const (
	Enroll Action = iota + 1
	Use
	Replace
)

// Apply stages a new value against the latest table under the owner's
// serialization. It cannot overwrite a racing change to the selected
// pin or endpoint. An unchanged result needs no storage transaction.
func (b Book) Apply(
	before Snapshot, action Action, id attest.PublicIdentity,
) (Book, Snapshot, error) {
	now, err := b.Snapshot(before.ref, before.key)
	if err != nil {
		return Book{}, Snapshot{}, err
	}
	if now != before || id == (attest.PublicIdentity{}) {
		return Book{}, Snapshot{}, ErrChanged
	}
	next := before
	switch action {
	case Enroll:
		if before.pin.number != 0 || before.associated {
			return Book{}, Snapshot{}, ErrChanged
		}
		if len(b.pins) >= InstallationLimit {
			return Book{}, Snapshot{}, ErrCapacity
		}
		next.pin = pin{identity: id, number: 1}
	case Use:
		if before.pin.identity != id {
			return Book{}, Snapshot{}, ErrChanged
		}
		if before.associated {
			return b, before, nil
		}
	case Replace:
		// The selected installation must already exist. A previously
		// unbound winning endpoint joins it in this same update.
		if before.pin.number == 0 || before.pin.identity == id {
			return Book{}, Snapshot{}, ErrChanged
		}
		if before.pin.number == math.MaxUint64 {
			return Book{}, Snapshot{}, ErrRevision
		}
		next.pin = pin{identity: id, number: before.pin.number + 1}
	default:
		return Book{}, Snapshot{}, ErrChanged
	}
	if !before.associated && len(b.keys) >= EndpointLimit {
		return Book{}, Snapshot{}, ErrCapacity
	}
	if next.pin != before.pin {
		for _, existing := range b.pins {
			if existing.identity == id {
				return Book{}, Snapshot{}, ErrChanged
			}
		}
		b.pins = maps.Clone(b.pins)
		b.pins[next.ref] = next.pin
	}
	if !before.associated {
		b.keys = maps.Clone(b.keys)
		b.keys[next.key] = next.ref
		next.associated = true
	}
	return b, next, nil
}
