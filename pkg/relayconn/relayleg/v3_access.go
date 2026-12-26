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
	v3Public  = 0x01
	v3Private = 0x02
	v3Prefix  = "psk2-"
	v3KeySize = 32
)

var (
	errV3Access = errors.New("invalid relay access configuration")
	errV3Binder = errors.New("invalid relay access binder")
	v3Base32    = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").
			WithPadding(base32.NoPadding)
)

type v3Redacted struct{}

func (v3Redacted) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("[redacted]"))
}

func (v3Redacted) MarshalText() ([]byte, error) {
	return []byte("[redacted]"), nil
}

func (v3Redacted) LogValue() slog.Value {
	return slog.StringValue("[redacted]")
}

// An omitted or discarded policy is never public. All aliases share one
// lifetime. Only the explicit generation operation returns printable text.
type v3Access struct {
	v3Redacted
	state *v3AccessState
}

type v3AccessState struct {
	v3Redacted
	key  [v3KeySize]byte
	mu   sync.Mutex
	mode byte
}

func publicV3() v3Access {
	return v3Access{state: &v3AccessState{mode: v3Public}}
}

func generateV3AccessKey() (string, error) {
	var key [v3KeySize]byte
	defer clear(key[:])
	if _, err := rand.Read(key[:]); err != nil || key == ([v3KeySize]byte{}) {
		return "", errV3Access
	}
	return v3Prefix + v3Base32.EncodeToString(key[:]), nil
}

func privateV3(text string) (v3Access, error) {
	body, ok := strings.CutPrefix(text, v3Prefix)
	if !ok || len(body) != v3Base32.EncodedLen(v3KeySize) {
		return v3Access{}, errV3Access
	}
	raw, err := v3Base32.DecodeString(body)
	defer clear(raw)
	if err != nil || len(raw) != v3KeySize ||
		[v3KeySize]byte(raw) == ([v3KeySize]byte{}) ||
		v3Base32.EncodeToString(raw) != body {
		return v3Access{}, errV3Access
	}
	return v3Access{state: &v3AccessState{
		mode: v3Private, key: [v3KeySize]byte(raw),
	}}, nil
}

func (a v3Access) discard() {
	if s := a.state; s != nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		clear(s.key[:])
		s.mode = 0
	}
}

// mode checks explicit local configuration before any exchange work.
func (a v3Access) mode() (byte, error) {
	s := a.state
	if s == nil {
		return 0, errV3Access
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	empty := s.key == ([v3KeySize]byte{})
	if s.mode == v3Public && empty || s.mode == v3Private && !empty {
		return s.mode, nil
	}
	return 0, errV3Access
}

// bind writes or checks the binder before deriving the private mix over
// the exact complete hello. Public mode contributes a zero-length mix.
func (a v3Access) bind(c *[v3ClientSize]byte, write bool) ([]byte, error) {
	s := a.state
	if s == nil {
		return nil, errV3Access
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.mode == 0 || c[v3ModeAt] != s.mode {
		return nil, errV3Access
	}
	binder := c[v3BinderAt:]
	if s.mode == v3Public {
		if [v3KeySize]byte(binder) != ([v3KeySize]byte{}) {
			return nil, errV3Binder
		}
		return nil, nil
	}
	if s.mode != v3Private {
		return nil, errV3Access
	}
	mac := macV3(s.key[:], domain.RelayAccessBinder.Prefix(), c[:v3BinderAt])
	defer clear(mac)
	if write {
		copy(binder, mac[:v3KeySize])
	} else if !hmac.Equal(binder, mac[:v3KeySize]) {
		return nil, errV3Binder
	}
	return macV3(s.key[:], domain.RelayAccessMix.Prefix(), c[:]), nil
}
