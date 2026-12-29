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

// The offline and network clients use the same storage boundary.
// Selection never infers creation from a missing path.
type Mode string

const (
	Create    Mode = "create"
	Reopen    Mode = "reopen"
	Incognito Mode = "incognito"

	keychainService = "kamune-v3"
)

var (
	ErrRequest    = errors.New("invalid v3 storage request")
	ErrBackend    = errors.New("v3 requires the built-in storage engine")
	ErrSelection  = errors.New("storage selection is no longer current")
	ErrKeychain   = errors.New("v3 keychain unavailable")
	ErrPassphrase = engine.ErrPassphrase
	ErrUnlock     = engine.ErrWrongPassphrase
)

// Backend exists only to reject an injected legacy store at the
// boundary. Never call it, even to determine its format or close it.
type StorageRequest struct {
	Backend any
	Mode    Mode
	Path    string
}

// Clients may provide OS keychain operations. Only the library chooses
// the namespace and account. There is no path or v2 account fallback.
type Keychain struct {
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

type Client struct{ *clientState }

type clientState struct {
	ctx      context.Context
	keychain Keychain
	active   *Profile
	pending  *Selection
	clientRuntime
	mu          sync.Mutex
	closed      bool
	application uint8
}

func newWithRuntime(
	ctx context.Context, application uint8, keys Keychain, rt clientRuntime,
) (*Client, error) {
	if err := peerpin.CheckContext(ctx); err != nil {
		return nil, err
	}
	if application < Terminal || application > Daemon {
		return nil, ErrRequest
	}
	return &Client{&clientState{ctx: ctx, application: application,
		clientRuntime: rt, keychain: keys}}, nil
}

// A profile is one lifetime, even after reopening the same file.
// Only the client owns its store and shutdown sequence.
type Profile struct {
	channels
	file  *engine.File
	owner engine.FileOwner
	path  string
	id    string
}

func (p *Profile) Identity() attest.PublicIdentity {
	return p.owner.Identity()
}

func (p *Profile) close() error {
	return errors.Join(p.stop(), p.owner.Close())
}

func (c *Client) Active() *Profile {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.active
}

func (c *Client) Close() error {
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
type Selection struct {
	client      *clientState
	file        *engine.File
	path        string
	id          string
	mode        Mode
	defaultPath bool
}

func (s *Selection) ID() string { return s.id }

// Selection resolves only the latest operation on this exact client.
// Unlock compares the ticket again under the transition lock.
func (c *Client) Selection(id string) (*Selection, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.pending == nil || id != c.pending.id {
		return nil, ErrSelection
	}
	return c.pending, nil
}

// Cancel cannot invalidate a later selection.
func (s *Selection) Cancel() {
	s.client.mu.Lock()
	defer s.client.mu.Unlock()
	if s.client.pending == s {
		s.client.pending = nil
	}
}

func (s *Selection) Path() string { return s.path }

func (c *Client) Select(r StorageRequest) (*Selection, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pending = nil
	if c.closed {
		return nil, ErrSelection
	}
	if err := peerpin.CheckContext(c.ctx); err != nil {
		return nil, err
	}
	if r.Backend != nil {
		return nil, ErrBackend
	}
	s := &Selection{client: c.clientState, path: r.Path, mode: r.Mode}
	switch r.Mode {
	case Incognito:
		if r.Path != "" {
			return nil, ErrRequest
		}
	case Create, Reopen:
		if err := s.selectPath(); err != nil {
			return nil, err
		}
	default:
		return nil, ErrRequest
	}
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, err
	}
	s.id = hex.EncodeToString(id[:])
	c.pending = s
	return s, nil
}

func (s *Selection) selectPath() error {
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
	if s.mode == Create {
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
	file, err := engine.InspectFile(s.path)
	s.file = file
	return err
}

// A missing or incorrect saved passphrase never changes or removes
// the item. The caller may retry the same selection manually.
func (s *Selection) UnlockSaved() (*Profile, error) {
	c := s.client
	c.mu.Lock()
	defer c.mu.Unlock()
	if s != c.pending {
		return nil, ErrSelection
	}
	if s.mode != Reopen || c.keychain.Get == nil {
		return nil, ErrKeychain
	}
	if err := s.file.CheckPath(); err != nil {
		return nil, err
	}
	value, err := c.keychain.Get(keychainService, s.file.Account())
	if err != nil {
		return nil, ErrKeychain
	}
	pass := []byte(value)
	defer clear(pass)
	return s.unlock(pass)
}

func (s *Selection) Unlock(pass []byte) (*Profile, error) {
	s.client.mu.Lock()
	defer s.client.mu.Unlock()
	return s.unlock(pass)
}

// Remember is a separate optional operation after publication.
// Authenticate the supplied passphrase against this exact active file.
func (c *Client) Remember(p *Profile, pass []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if p == nil || p != c.active || p.file == nil {
		return ErrSelection
	}
	if c.keychain.Set == nil {
		return ErrKeychain
	}
	if err := p.file.CheckUnlock(p.owner, pass); err != nil {
		return err
	}
	if c.keychain.Set(keychainService, p.file.Account(), string(pass)) != nil {
		return ErrKeychain
	}
	return nil
}

func (s *Selection) unlock(pass []byte) (*Profile, error) {
	c := s.client
	if c.pending != s {
		return nil, ErrSelection
	}
	if err := peerpin.CheckContext(c.ctx); err != nil {
		return nil, err
	}
	if s.mode != Incognito && len(pass) == 0 {
		return nil, ErrPassphrase
	}
	old := c.active
	var owner engine.FileOwner
	var err error
	switch {
	case s.mode == Incognito:
		if len(pass) != 0 {
			return nil, ErrRequest
		}
		owner, err = engine.NewIncognito()
	case s.mode == Create:
		if s.defaultPath {
			if err := os.MkdirAll(filepath.Dir(s.path), 0700); err != nil {
				return nil, err
			}
		}
		c.pending = nil
		s.file, err = engine.InitializeFile(s.path, pass)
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
	p := &Profile{owner: owner, file: s.file, path: s.path, id: s.id}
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

// Ready is safe to display. A keychain save failure is distinct
// from an unlock failure. The owner is already active at this point.
type Ready struct {
	ProfileID      string `json:"profile_id"`
	OwnFingerprint string `json:"own_fingerprint"`
	Saved          bool   `json:"saved"`
}

func (p *Profile) Ready() (Ready, error) {
	digest, err := p.Identity().PeerFingerprint()
	if err != nil {
		return Ready{}, err
	}
	return Ready{ProfileID: p.id,
		OwnFingerprint: fingerprint.EnglishV1(digest)}, nil
}

// Submit a manual or saved passphrase, never both. Use only the
// ticket's stored intent and file, even if the UI path has changed.
func (c *Client) Submit(
	id string, pass []byte, saved, remember bool,
) (Ready, error) {
	var zero Ready
	s, err := c.Selection(id)
	if err != nil {
		return zero, err
	}
	if s.mode == Incognito && (remember || saved) ||
		saved && (remember || len(pass) != 0 || s.mode != Reopen) {
		return zero, ErrRequest
	}
	var p *Profile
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
