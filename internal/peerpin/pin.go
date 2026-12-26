// Package peerpin defines the private RFC007 contact pin transaction.
package peerpin

import (
	"context"
	"errors"
	"time"

	"github.com/kamune-org/kamune/internal/peercred"
	"github.com/kamune-org/kamune/pkg/attest"
)

var ErrChanged = errors.New("peer pin or context changed")

// CheckContext includes equality at a deadline even when the runtime
// hasn't scheduled the cancellation callback yet. Check at the final
// decision inside the owner as well as at verification transitions.
func CheckContext(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if end, ok := ctx.Deadline(); ok && !time.Now().Before(end) {
		return context.DeadlineExceeded
	}
	return nil
}

// Contact is a nonzero local reference. It is never sent on the wire.
type Contact [16]byte

// A Scope is unique to one store lifetime. Public key equality alone
// cannot distinguish two independently opened copies of the same file.
type Scope struct {
	key peercred.Key
}

func NewScope(key peercred.Key) *Scope {
	return &Scope{key: key}
}

type Revision struct {
	Scope    *Scope
	Identity attest.PublicIdentity
	Number   uint64
	Contact  Contact
}

// ValidFor checks the prototype's enrollment-only revisions. A present
// pin has revision one. No operation can remove or replace it here.
func (r Revision) ValidFor(k peercred.Key) bool {
	if r.Scope == nil || r.Contact == (Contact{}) || !k.SameActive(r.Scope.key) {
		return false
	}
	if r.Identity == (attest.PublicIdentity{}) {
		return r.Number == 0
	}
	return r.Number == 1 && r.Identity != k.Identity()
}

// Owner is bound to one contact. Serialize commit with cancellation,
// revocation and close. Check the exact snapshot, including absence,
// before writing. Recheck unchanged pins without writing. Never reuse
// a revision. Only the peer gate can supply an approved candidate.
type Owner interface {
	Snapshot(context.Context) (Revision, error)
	Commit(context.Context, Revision, attest.PublicIdentity) (Revision, error)
}
