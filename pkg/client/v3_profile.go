//go:build kamune_v3_integration || kamune_v3_profile

// Package client shares one identity lifecycle across the v3 clients.
package client

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"sync"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/pkg/attest"
	"github.com/kamune-org/kamune/pkg/fingerprint"
)

// The offline and integration clients use the same storage boundary.
// Selection never infers creation from a missing path.
type V3Mode string

const (
	V3Create    V3Mode = "create"
	V3Reopen    V3Mode = "reopen"
	V3Incognito V3Mode = "incognito"

	v3KeychainService = "kamune-v3"
)

var (
	ErrV3Request    = errors.New("invalid v3 storage request")
	ErrV3Backend    = errors.New("v3 requires the built-in storage engine")
	ErrV3Selection  = errors.New("storage selection is no longer current")
	ErrV3Keychain   = errors.New("v3 keychain unavailable")
	ErrV3Passphrase = engine.ErrV3Passphrase
	ErrV3Unlock     = engine.ErrWrongPassphrase
)

// Backend exists only to reject an injected legacy store at the
// boundary. Never call it, even to determine its format or close it.
type V3StorageRequest struct {
	Backend engine.Store
	Mode    V3Mode
	Path    string
}

// Clients may provide OS keychain operations. Only the library chooses
// the namespace and account. There is no path or v2 account fallback.
type V3Keychain struct {
	Delete func(service, account string) error
	Get    func(service, account string) (string, error)
	Set    func(service, account, pass string) error
}

// Preferences are local to each client. History belongs to the profile.
const (
	Terminal uint8 = 1
	Bus      uint8 = 2
	Daemon   uint8 = 3
)

type V3Client struct{ *v3ClientState }

type v3ClientState struct {
	ctx      context.Context
	keychain V3Keychain
	active   *V3Profile
	pending  *V3Selection
	v3Runtime
	mu          sync.Mutex
	closed      bool
	application uint8
}

func newV3(
	ctx context.Context, application uint8, keys V3Keychain, rt v3Runtime,
) (*V3Client, error) {
	if err := peerpin.CheckContext(ctx); err != nil {
		return nil, err
	}
	if application < Terminal || application > Daemon {
		return nil, ErrV3Request
	}
	return &V3Client{&v3ClientState{ctx: ctx, application: application,
		v3Runtime: rt, keychain: keys}}, nil
}

// A profile is one lifetime, even after reopening the same file.
// Only the client owns its store and shutdown sequence.
type V3Profile struct {
	v3Channels
	file  *engine.V3File
	owner engine.V3FileOwner
	path  string
	id    string
}

func (p *V3Profile) Identity() attest.PublicIdentity {
	return p.owner.Identity()
}

func (p *V3Profile) close() error {
	return errors.Join(p.stop(), p.owner.Close())
}

func (c *V3Client) Active() *V3Profile {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.active
}

func (c *V3Client) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	old := c.active
	c.invalidate()
	c.closed, c.pending, c.active = true, nil, nil
	if old != nil {
		return old.close()
	}
	return nil
}

// Freeze path, intent and the selected image before prompting. No
// password or session rights survive in the ticket.
type V3Selection struct {
	client      *v3ClientState
	file        *engine.V3File
	path        string
	id          string
	mode        V3Mode
	defaultPath bool
}

func (s *V3Selection) ID() string { return s.id }

// Selection resolves only the latest operation on this exact client.
// Unlock compares the ticket again under the transition lock.
func (c *V3Client) Selection(id string) (*V3Selection, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.pending == nil || id != c.pending.id {
		return nil, ErrV3Selection
	}
	return c.pending, nil
}

// Cancel cannot invalidate a later selection.
func (s *V3Selection) Cancel() {
	s.client.mu.Lock()
	defer s.client.mu.Unlock()
	if s.client.pending == s {
		s.client.pending = nil
	}
}

func (s *V3Selection) Path() string { return s.path }

func (c *V3Client) Select(r V3StorageRequest) (*V3Selection, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pending = nil
	if c.closed {
		return nil, ErrV3Selection
	}
	if err := peerpin.CheckContext(c.ctx); err != nil {
		return nil, err
	}
	if r.Backend != nil {
		return nil, ErrV3Backend
	}
	s := &V3Selection{client: c.v3ClientState, path: r.Path, mode: r.Mode}
	switch r.Mode {
	case V3Incognito:
		if r.Path != "" {
			return nil, ErrV3Request
		}
	case V3Create, V3Reopen:
		if err := s.selectPath(); err != nil {
			return nil, err
		}
	default:
		return nil, ErrV3Request
	}
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, err
	}
	s.id = hex.EncodeToString(id[:])
	c.pending = s
	return s, nil
}

func (s *V3Selection) selectPath() error {
	if s.path == "" {
		s.path = os.Getenv("KAMUNE_DB_PATH")
	}
	if s.path == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return err
		}
		s.path = filepath.Join(home, ".config", "kamune-v3", "db")
		s.defaultPath = true
	}
	// Never clean a user path across intermediate symlinks.
	if s.mode == V3Create {
		if _, err := os.Lstat(s.path); err == nil {
			return os.ErrExist
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	if p := s.client.active; p != nil && p.path == s.path {
		s.file = p.file
		return s.file.CheckPath()
	}
	file, err := engine.InspectV3File(s.path)
	s.file = file
	return err
}

// A missing or incorrect saved passphrase never changes or removes
// the item. The caller may retry the same selection manually.
func (s *V3Selection) UnlockSaved() (*V3Profile, error) {
	c := s.client
	c.mu.Lock()
	defer c.mu.Unlock()
	if s != c.pending {
		return nil, ErrV3Selection
	}
	if s.mode != V3Reopen || c.keychain.Get == nil {
		return nil, ErrV3Keychain
	}
	if err := s.file.CheckPath(); err != nil {
		return nil, err
	}
	value, err := c.keychain.Get(v3KeychainService, s.file.Account())
	if err != nil {
		return nil, ErrV3Keychain
	}
	pass := []byte(value)
	defer clear(pass)
	return s.unlock(pass)
}

func (s *V3Selection) Unlock(pass []byte) (*V3Profile, error) {
	s.client.mu.Lock()
	defer s.client.mu.Unlock()
	return s.unlock(pass)
}

// Remember is a separate optional operation after publication.
// Authenticate the supplied passphrase against this exact active file.
func (c *V3Client) Remember(p *V3Profile, pass []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if p == nil || p != c.active || p.file == nil {
		return ErrV3Selection
	}
	if c.keychain.Set == nil {
		return ErrV3Keychain
	}
	if err := p.file.CheckUnlock(p.owner, pass); err != nil {
		return err
	}
	if c.keychain.Set(v3KeychainService, p.file.Account(), string(pass)) != nil {
		return ErrV3Keychain
	}
	return nil
}

func (s *V3Selection) unlock(pass []byte) (*V3Profile, error) {
	c := s.client
	if c.pending != s {
		return nil, ErrV3Selection
	}
	if err := peerpin.CheckContext(c.ctx); err != nil {
		return nil, err
	}
	if s.mode != V3Incognito && len(pass) == 0 {
		return nil, ErrV3Passphrase
	}
	old := c.active
	var owner engine.V3FileOwner
	var err error
	switch {
	case s.mode == V3Incognito:
		if len(pass) != 0 {
			return nil, ErrV3Request
		}
		owner, err = engine.NewV3Incognito()
	case s.mode == V3Create:
		if s.defaultPath {
			if err := os.MkdirAll(filepath.Dir(s.path), 0700); err != nil {
				return nil, err
			}
		}
		c.pending = nil
		s.file, err = engine.InitializeV3File(s.path, pass)
		if err == nil {
			owner, err = s.file.Open(pass)
		}
	case old != nil && s.file == old.file:
		if err := s.file.CheckUnlock(old.owner, pass); err != nil {
			return nil, err
		}
		c.invalidate()
		c.active, c.pending = nil, nil
		if err := old.stop(); err != nil {
			return nil, errors.Join(err, old.owner.Close())
		}
		owner, err = s.file.Transfer(old.owner, pass)
		if err != nil {
			return nil, errors.Join(err, old.owner.Close())
		}
		old = nil
	default:
		owner, err = s.file.Open(pass)
	}
	if err != nil {
		return nil, err
	}
	c.pending = nil
	p := &V3Profile{owner: owner, file: s.file, path: s.path, id: s.id}
	if err := c.start(p); err != nil {
		return nil, errors.Join(err, owner.Close())
	}
	if old != nil {
		c.active = nil
		c.invalidate()
		if err := old.close(); err != nil {
			return nil, errors.Join(err, p.close())
		}
	}
	c.active = p
	return p, nil
}

// V3Ready is safe to display. A keychain save failure is distinct
// from an unlock failure. The owner is already active at this point.
type V3Ready struct {
	ProfileID      string `json:"profile_id"`
	OwnFingerprint string `json:"own_fingerprint"`
	Saved          bool   `json:"saved"`
}

func (p *V3Profile) Ready() (V3Ready, error) {
	digest, err := p.Identity().PeerFingerprint()
	if err != nil {
		return V3Ready{}, err
	}
	return V3Ready{ProfileID: p.id,
		OwnFingerprint: fingerprint.EnglishV1(digest)}, nil
}

// Submit a manual or saved passphrase, never both. Use only the
// ticket's stored intent and file, even if the UI path has changed.
func (c *V3Client) Submit(
	id string, pass []byte, saved, remember bool,
) (V3Ready, error) {
	var zero V3Ready
	s, err := c.Selection(id)
	if err != nil {
		return zero, err
	}
	if s.mode == V3Incognito && (remember || saved) ||
		saved && (remember || len(pass) != 0 || s.mode != V3Reopen) {
		return zero, ErrV3Request
	}
	var p *V3Profile
	if saved {
		p, err = s.UnlockSaved()
	} else {
		p, err = s.Unlock(pass)
	}
	if err != nil {
		return zero, err
	}
	result, err := p.Ready()
	if err == nil && remember {
		result.Saved = c.Remember(p, pass) == nil
	}
	return result, err
}
