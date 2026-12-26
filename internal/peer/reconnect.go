package peer

import (
	"crypto/sha512"
	"errors"
	"sync"

	"github.com/kamune-org/kamune/internal/domain"
	"github.com/kamune-org/kamune/pkg/attest"
)

var ErrReconnectRoot = errors.New("invalid reconnect root transaction")

// RFC010 §7.4. The session ID is the complete ASCII value. Expand
// directly from the successful connection exporter with one context
// length covering P and ID together. No relay or service input enters R.
func reconnectRoot(
	exporter []byte, local, remote attest.PublicIdentity,
	gen generation, id sessionID,
) ([]byte, error) {
	if len(exporter) != sha512.Size || !id.valid() ||
		[sha512.Size]byte(exporter) == ([sha512.Size]byte{}) {
		return nil, ErrReconnectRoot
	}
	p, _, err := pairPrefix(local, remote, gen)
	if err != nil {
		return nil, err
	}
	root, err := expand(exporter, domain.ReconnectRoot.Prefix(),
		append(p, id...), sha512.Size)
	if err != nil {
		return nil, err
	}
	if [sha512.Size]byte(root) == ([sha512.Size]byte{}) {
		clear(root)
		return nil, ErrReconnectRoot
	}
	return root, nil
}

// A nil borrow means no association is permitted. Otherwise the owner
// must borrow exactly once, synchronously after its final checks, staging
// R in that transaction only. Abort on any staging or borrowing error.
// The owner must enforce this before commit. A check after the fact
// cannot undo an invalid durable commit.
type rootBorrow func(stage func([]byte) error) error

type rootLoan struct {
	source     records
	generation generation
	mu         sync.Mutex
	staged     bool
	rejected   bool
}

func (l *rootLoan) borrow(stage func([]byte) error) error {
	l.mu.Lock()
	r := l.source
	l.source = records{}
	if stage == nil || r.recordState == nil {
		l.rejected = true
		l.mu.Unlock()
		return ErrReconnectRoot
	}
	root, err := reconnectRoot(
		r.exporter, r.local.Identity(), r.attached.pin.Identity,
		l.generation, r.attached.id,
	)
	l.mu.Unlock()
	if err != nil {
		return err
	}
	defer clear(root)
	if err := stage(root); err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.rejected {
		return ErrReconnectRoot
	}
	l.staged = true
	return nil
}

// Called before publishing a new connection or under the pair owner
// and record locks. No caller can retain access to the exporter.
func (r records) withRoot(gen generation, tx func(rootBorrow) error) error {
	return r.lendRoot(gen, false, tx)
}

// Only confirmation can discover a pair-only outcome during staging.
// An expired selected chat must not even derive its routing root.
func (r records) lendRoot(
	gen generation, conditional bool, tx func(rootBorrow) error,
) error {
	if gen == (generation{}) {
		return tx(nil)
	}
	l := &rootLoan{source: r, generation: gen}
	err := tx(l.borrow)
	l.mu.Lock()
	defer l.mu.Unlock()
	unused := l.source.recordState != nil
	l.source = records{}
	if err == nil && (l.rejected || !l.staged && (!conditional || !unused)) {
		return ErrReconnectRoot
	}
	return err
}
