//go:build kamune_v3_integration

package engine

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/internal/peerstate"
	"github.com/kamune-org/kamune/pkg/attest"
)

type V3TestThread struct {
	ID       string
	Identity attest.PublicIdentity
	Messages []V3Message
	Contact  peerpin.Contact
	Archived bool
}

func (p V3TestLedger) EnableClient(app uint8) error {
	if !testing.Testing() || p.testLedgerOwner == nil || app < 1 || app > 3 {
		return ErrV3Client
	}
	s := p.store
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.app != 0 || p.claimed {
		return ErrV3Closed
	}
	s.notice = make(chan struct{})
	s.app = app
	return nil
}

// Called under the record's retirement gate and send/receive queue.
// Never change a successful network result into a retryable failure.
func (p V3TestLedger) RecordChat(
	pin peerpin.Revision, handle peerstate.Handle, id peerstate.ID,
	local bool, sent time.Time, data []byte,
) error {
	s := p.store
	s.mu.Lock()
	defer s.mu.Unlock()
	if !p.claimed || s.closed {
		return ErrV3Closed
	}
	if s.app == 0 || s.client.Settings[s.app-1].DisableHistory {
		return nil
	}
	current := s.ledger.Sessions[id]
	if current == nil || current.Remote != pin.Identity || !current.Owns(handle) {
		return peerstate.ErrStale
	}
	table, err := s.pinTableLocked()
	if err != nil {
		return err
	}
	if !s.matches(table, pin) {
		return peerpin.ErrChanged
	}
	next := s.client
	err = next.appendChat(pin, current, V3Message{
		Local: local, Stored: time.Now().UTC(), Sent: sent.UTC(), Data: data,
	})
	if err == nil {
		err = s.saveClient(next)
	}
	if err != nil {
		if s.closed {
			return err
		}
		if s.warning == "" {
			s.warning = "history_save_failed"
			if errors.Is(err, ErrV3HistoryFull) {
				s.warning = "history_full"
			}
			close(s.notice)
		}
	}
	return nil
}

func (p V3TestLedger) Settings(next *V3Settings) (V3Settings, error) {
	s := p.store
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.app == 0 || !p.claimed {
		return V3Settings{}, ErrV3Closed
	}
	if _, err := s.pinTableLocked(); err != nil {
		return V3Settings{}, err
	}
	if next != nil {
		if !next.Valid() {
			return V3Settings{}, ErrV3Client
		}
		d := s.client
		d.Settings[s.app-1] = *next
		if err := s.saveClient(d); err != nil {
			return V3Settings{}, err
		}
	}
	return s.client.Settings[s.app-1], nil
}

// The archive is derived from the current pin. Even changing back to
// the original identity cannot convert the old revision into a live one.
func (p V3TestLedger) History() ([]V3TestThread, string, error) {
	s := p.store
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.app == 0 || !p.claimed {
		return nil, "", ErrV3Closed
	}
	table, err := s.pinTableLocked()
	if err != nil {
		return nil, "", err
	}
	result := make([]V3TestThread, 0, len(s.client.History))
	for _, t := range s.client.History {
		id, err := attest.ParsePublicIdentity(t.Identity)
		if err != nil {
			return nil, "", ErrV3Client
		}
		i, found := table.find(t.Contact)
		archive := !found || table[i].number != t.Revision || table[i].identity != id
		msgs := slices.Clone(t.Messages)
		for j := range msgs {
			msgs[j].Data = bytes.Clone(msgs[j].Data)
		}
		result = append(result, V3TestThread{
			ID: string(t.ID), Identity: id, Contact: t.Contact, Messages: msgs,
			Archived: archive,
		})
	}
	return result, s.warning, nil
}

// A single sticky notice per open profile. No consumer can block a
// network queue, consume another reader's warning or outlive shutdown.
func (p V3TestLedger) WaitHistoryWarning(ctx context.Context) (string, error) {
	s := p.store
	s.mu.Lock()
	notice := s.notice
	s.mu.Unlock()
	if notice == nil {
		return "", ErrV3Closed
	}
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case <-notice:
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return "", ErrV3Closed
	}
	return s.warning, nil
}

type V3TestContact struct {
	Identity attest.PublicIdentity
	Ref      peerpin.Contact
	Paired   bool
	Eligible bool
}

// Contact discovery is independent of message retention. These facts
// describe one snapshot and cannot authorize any network operation.
func (p V3TestLedger) Contacts() ([]V3TestContact, error) {
	s := p.store
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.app == 0 || !p.claimed {
		return nil, ErrV3Closed
	}
	table, err := s.pinTableLocked()
	if err != nil {
		return nil, err
	}
	if err := s.checkLedger(table, s.ledger); err != nil {
		return nil, err
	}
	out := make([]V3TestContact, len(table))
	for i, pin := range table {
		c := V3TestContact{Ref: pin.contact, Identity: pin.identity}
		if pair := s.ledger.Peers[pin.identity]; pair != nil {
			c.Paired = pair.Generation != (peerstate.Generation{})
			c.Eligible = pair.Automatic(pair.PairRevision)
		}
		out[i] = c
	}
	return out, nil
}
