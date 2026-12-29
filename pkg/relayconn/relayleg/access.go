package relayleg

import (
	"crypto/hmac"
	"crypto/rand"
	"encoding/base32"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"

	"github.com/kamune-org/kamune/internal/domain"
)

const (
	publicMode  = 0x01
	privateMode = 0x02
	prefix      = "psk2-"
	keySize     = 32
)

var (
	errAccess      = errors.New("invalid relay access configuration")
	errBinder      = errors.New("invalid relay access binder")
	accessEncoding = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").
			WithPadding(base32.NoPadding)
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

// An omitted or discarded policy is never public. All aliases share one
// lifetime. Only the explicit generation operation returns printable text.
type accessPolicy struct {
	redacted
	state *accessState
}

type accessState struct {
	redacted
	key  [keySize]byte
	mu   sync.Mutex
	mode byte
}

func publicAccess() accessPolicy {
	return accessPolicy{state: &accessState{mode: publicMode}}
}

func generateAccessKey() (string, error) {
	var key [keySize]byte
	defer clear(key[:])
	if _, err := rand.Read(key[:]); err != nil || key == ([keySize]byte{}) {
		return "", errAccess
	}
	return prefix + accessEncoding.EncodeToString(key[:]), nil
}

func privateAccess(text string) (accessPolicy, error) {
	body, ok := strings.CutPrefix(text, prefix)
	if !ok || len(body) != accessEncoding.EncodedLen(keySize) {
		return accessPolicy{}, errAccess
	}
	raw, err := accessEncoding.DecodeString(body)
	defer clear(raw)
	if err != nil || len(raw) != keySize ||
		[keySize]byte(raw) == ([keySize]byte{}) ||
		accessEncoding.EncodeToString(raw) != body {
		return accessPolicy{}, errAccess
	}
	return accessPolicy{state: &accessState{
		mode: privateMode, key: [keySize]byte(raw),
	}}, nil
}

func (a accessPolicy) discard() {
	if s := a.state; s != nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		clear(s.key[:])
		s.mode = 0
	}
}

// mode checks explicit local configuration before any exchange work.
func (a accessPolicy) mode() (byte, error) {
	s := a.state
	if s == nil {
		return 0, errAccess
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	empty := s.key == ([keySize]byte{})
	if s.mode == publicMode && empty || s.mode == privateMode && !empty {
		return s.mode, nil
	}
	return 0, errAccess
}

// bind writes or checks the binder before deriving the private mix over
// the exact complete hello. Public mode contributes a zero-length mix.
func (a accessPolicy) bind(c *[clientSize]byte, write bool) ([]byte, error) {
	s := a.state
	if s == nil {
		return nil, errAccess
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.mode == 0 || c[modeAt] != s.mode {
		return nil, errAccess
	}
	binder := c[binderAt:]
	if s.mode == publicMode {
		if [keySize]byte(binder) != ([keySize]byte{}) {
			return nil, errBinder
		}
		return nil, nil
	}
	if s.mode != privateMode {
		return nil, errAccess
	}
	mac := computeMAC(s.key[:], domain.RelayAccessBinder.Prefix(), c[:binderAt])
	defer clear(mac)
	if write {
		copy(binder, mac[:keySize])
	} else if !hmac.Equal(binder, mac[:keySize]) {
		return nil, errBinder
	}
	return computeMAC(s.key[:], domain.RelayAccessMix.Prefix(), c[:]), nil
}
