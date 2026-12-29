package config

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/BurntSushi/toml"

	"github.com/kamune-org/kamune/pkg/relayconn/relayleg"
)

type Config struct {
	Access    relayleg.ServiceAccess `toml:"-"`
	Server    Server                 `toml:"server"`
	Diagnose  Diagnose               `toml:"diagnose"`
	Session   Session                `toml:"session"`
	RateLimit RateLimit              `toml:"rate_limit"`
	WS        WS                     `toml:"ws"`
	TCP       TCP                    `toml:"tcp"`
	TLS       TLS                    `toml:"tls"`
	WSS       WSS                    `toml:"wss"`
	Broker    Broker                 `toml:"broker"`
}

type Server struct {
	Version   int      `toml:"version"`
	Mode      string   `toml:"access"`
	AccessKey *string  `toml:"access_key"`
	Endpoints []string `toml:"endpoints"`
	Password  string   `toml:"-"` // Only used by the legacy handler tests.
	// ClientIPHeader is the one request header read for the client address
	// when the TCP peer is in TrustedProxies. X-Forwarded-For is read from
	// the right, skipping trusted hops. Any other header must hold a single
	// address that the proxy sets itself. Empty means
	// DefaultClientIPHeader.
	ClientIPHeader string `toml:"client_ip_header"`
	// DataDir holds the deployment identity and the
	// self-signed certificate it creates for a [tls] or [wss] listener
	// with no cert_file and key_file. Keeping it lets clients pin the
	// certificate. Empty means DefaultDataDir.
	DataDir string `toml:"data_dir"`
	// LogLevel is the least severe level logged: debug, info, warn or
	// error. Empty means info. Only debug logs client addresses on
	// success, and which peers registered.
	LogLevel       string   `toml:"log_level"`
	TrustedProxies []string `toml:"trusted_proxies"`
}

// Level returns the slog level LogLevel names, or info when it is empty.
func (s Server) Level() (slog.Level, error) {
	var level slog.Level
	if s.LogLevel == "" {
		return slog.LevelInfo, nil
	}
	if err := level.UnmarshalText([]byte(s.LogLevel)); err != nil {
		return 0, fmt.Errorf(
			"server.log_level must be debug, info, warn or error, "+
				"got %q", s.LogLevel,
		)
	}
	return level, nil
}

// DefaultDataDir returns the directory used when server.data_dir is
// empty: kamune-relay-v3 in the user's configuration directory, such as
// ~/.config/kamune-relay-v3 on Linux (see os.UserConfigDir).
func DefaultDataDir() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf(
			"no default data dir, set server.data_dir: %w", err,
		)
	}
	return filepath.Join(dir, "kamune-relay-v3"), nil
}

// DefaultClientIPHeader is the client address header read from a trusted
// proxy when server.client_ip_header is not set.
const DefaultClientIPHeader = "X-Forwarded-For"

type Diagnose struct {
	Enabled bool   `toml:"enabled"`
	Address string `toml:"address"`
}

type WS struct {
	Enabled bool   `toml:"enabled"`
	Address string `toml:"address"`
}

type TCP struct {
	Enabled bool   `toml:"enabled"`
	Address string `toml:"address"`
}

type TLS struct {
	Enabled  bool   `toml:"enabled"`
	Address  string `toml:"address"`
	CertFile string `toml:"cert_file"`
	KeyFile  string `toml:"key_file"`
}

type WSS struct {
	Enabled  bool   `toml:"enabled"`
	Address  string `toml:"address"`
	CertFile string `toml:"cert_file"`
	KeyFile  string `toml:"key_file"`
}

type Session struct {
	TokenTTL              time.Duration `toml:"token_ttl"`
	SessionTTL            time.Duration `toml:"session_ttl"`
	HandshakeTimeout      time.Duration `toml:"handshake_timeout"`
	MaxConcurrentSessions int           `toml:"max_concurrent_sessions"`
	MaxMessageSize        int           `toml:"max_message_size"`
}

// Broker configures the UDP signaling broker (STUN-like IP echo + signal
// introduction for P2P hole-punching).
type Broker struct {
	Enabled         bool          `toml:"enabled"`
	Address         string        `toml:"address"`
	RegistrationTTL time.Duration `toml:"registration_ttl"`
}

type RateLimit struct {
	Disabled   bool          `toml:"disabled"`
	TimeWindow time.Duration `toml:"time_window"`
	Quota      uint64        `toml:"quota"`
	MaxEntries int           `toml:"max_entries"`
}

const (
	defaultRateLimitWindow     = time.Minute
	defaultRateLimitQuota      = uint64(20)
	defaultRateLimitMaxEntries = 100_000
)

func (rl RateLimit) IsEnabled() bool {
	return !rl.Disabled
}

// DefaultHandshakeTimeout is session.handshake_timeout when it is unset or
// 0. The handshake has no "no limit" setting: the timeout is what stops a
// client that connects and never registers from holding its connection.
const DefaultHandshakeTimeout = 30 * time.Second

// Bounds of session.max_message_size, the largest relay frame, in bytes,
// that the relay reads from a client. A TCP or TLS frame cannot exceed
// 65535 bytes, whatever the setting; it limits WebSocket messages.
const (
	// DefaultMaxMessageSize is used when max_message_size is 0.
	DefaultMaxMessageSize = 65536
	// MinMaxMessageSize is the smallest allowed value. A kamune peer's
	// largest frame, once wrapped and sealed for the relay, fits in 65535
	// bytes and must fit here too, or every message padded to that size
	// would end its session.
	MinMaxMessageSize = 65536
	// MaxMaxMessageSize is the largest allowed value: the most a relayconn
	// client reads in one WebSocket message. A larger frame could only end
	// the sender's session, and would let every connection hold more
	// memory.
	MaxMaxMessageSize = 2 * 65536
)

// Validate returns an error if any field of c has a value that would put
// the relay into a degraded state. It is deliberately permissive about
// zero values that have an established "no limit" (session_ttl) or
// "default" (max_message_size) meaning and restrictive about values that
// would silently degrade behavior (token_ttl, max_concurrent_sessions).
func (c Config) Validate() error {
	for _, cidr := range c.Server.TrustedProxies {
		if _, _, err := net.ParseCIDR(cidr); err != nil {
			return fmt.Errorf("server.trusted_proxies contains invalid CIDR %q", cidr)
		}
	}
	if _, err := c.Server.Level(); err != nil {
		return err
	}
	if h := c.Server.ClientIPHeader; h != "" && !validHeaderName(h) {
		return fmt.Errorf(
			"server.client_ip_header is not a valid header name: %q", h,
		)
	}
	if c.Session.MaxConcurrentSessions <= 0 {
		return fmt.Errorf(
			"session.max_concurrent_sessions must be > 0, got %d",
			c.Session.MaxConcurrentSessions,
		)
	}
	if c.Session.TokenTTL <= 0 {
		return fmt.Errorf(
			"session.token_ttl must be > 0, got %s",
			c.Session.TokenTTL,
		)
	}
	if c.Session.SessionTTL < 0 {
		return fmt.Errorf(
			"session.session_ttl must be >= 0 (0 = no limit), got %s",
			c.Session.SessionTTL,
		)
	}
	if m := c.Session.MaxMessageSize; m != 0 &&
		(m < MinMaxMessageSize || m > MaxMaxMessageSize) {
		return fmt.Errorf(
			"session.max_message_size must be 0 (default %d) or "+
				"from %d to %d, got %d",
			DefaultMaxMessageSize, MinMaxMessageSize, MaxMaxMessageSize, m,
		)
	}
	if c.RateLimit.IsEnabled() {
		if c.RateLimit.TimeWindow <= 0 {
			return fmt.Errorf(
				"rate_limit.time_window must be > 0, got %s",
				c.RateLimit.TimeWindow,
			)
		}
		if c.RateLimit.Quota == 0 {
			return fmt.Errorf("rate_limit.quota must be > 0")
		}
		maxInt := uint64(^uint(0) >> 1)
		if c.RateLimit.Quota > maxInt {
			return fmt.Errorf(
				"rate_limit.quota exceeds platform int maximum: %d",
				c.RateLimit.Quota,
			)
		}
		if c.RateLimit.MaxEntries < 0 {
			return fmt.Errorf(
				"rate_limit.max_entries must be >= 0, got %d",
				c.RateLimit.MaxEntries,
			)
		}
	}
	// Cert file paths must both be set or both be empty. Both-empty with
	// tls.enabled = true uses the self-signed cert kept in server.data_dir.
	if c.TLS.Enabled && (c.TLS.CertFile == "") != (c.TLS.KeyFile == "") {
		return fmt.Errorf(
			"tls.cert_file and tls.key_file must both be set or "+
				"both be empty, got cert_file=%q key_file=%q",
			c.TLS.CertFile, c.TLS.KeyFile,
		)
	}
	if c.WSS.Enabled && (c.WSS.CertFile == "") != (c.WSS.KeyFile == "") {
		return fmt.Errorf(
			"wss.cert_file and wss.key_file must both be set or "+
				"both be empty, got cert_file=%q key_file=%q",
			c.WSS.CertFile, c.WSS.KeyFile,
		)
	}
	if c.Session.HandshakeTimeout < 0 {
		return fmt.Errorf(
			"session.handshake_timeout must be >= 0 (0 = default %s), "+
				"got %s",
			DefaultHandshakeTimeout, c.Session.HandshakeTimeout,
		)
	}
	if c.Diagnose.Enabled && c.Diagnose.Address == "" {
		return fmt.Errorf("diagnose.address must not be empty when enabled")
	}
	if c.WS.Enabled && c.WS.Address == "" {
		return fmt.Errorf("ws.address must not be empty when enabled")
	}
	if c.TCP.Enabled && c.TCP.Address == "" {
		return fmt.Errorf("tcp.address must not be empty when enabled")
	}
	if c.TLS.Enabled && c.TLS.Address == "" {
		return fmt.Errorf("tls.address must not be empty when enabled")
	}
	if c.WSS.Enabled && c.WSS.Address == "" {
		return fmt.Errorf("wss.address must not be empty when enabled")
	}
	if c.Broker.Enabled && c.Broker.Address == "" {
		return fmt.Errorf("broker.address must not be empty when enabled")
	}
	if !c.Diagnose.Enabled && !c.WS.Enabled && !c.TCP.Enabled &&
		!c.TLS.Enabled && !c.WSS.Enabled && !c.Broker.Enabled {
		return fmt.Errorf(
			"at least one server must be enabled " +
				"(diagnose, ws, tcp, tls, wss, or broker)",
		)
	}
	return nil
}

// validHeaderName reports whether s is an HTTP field name (RFC 9110 token).
func validHeaderName(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9':
		case strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0:
		default:
			return false
		}
	}
	return true
}

const EnvKey = "KAMUNE_RELAY_CONFIG"

// ErrUnknownKey is returned by New for a config with a key that no
// setting has.
var ErrUnknownKey = errors.New("unknown config key")

// New loads config from the given file path. If path is empty, it falls back to
// the KAMUNE_RELAY_CONFIG environment variable. Returns an error if neither
// source is available, parsing fails, or the config has a key that no
// setting has (ErrUnknownKey).
func New(path string) (Config, error) {
	var data []byte
	if path != "" {
		raw, err := os.ReadFile(path)
		if err != nil {
			return Config{}, errors.New("cannot read relay configuration")
		}
		data = raw
	} else {
		raw, ok := os.LookupEnv(EnvKey)
		if !ok || raw == "" {
			return Config{}, fmt.Errorf(
				"no config file (-c) and %s env var not set", EnvKey,
			)
		}
		data = []byte(raw)
	}

	defer clear(data)
	cfg := Config{
		Server: Server{
			ClientIPHeader: DefaultClientIPHeader,
		},
		Broker: Broker{RegistrationTTL: time.Minute},
		Session: Session{
			TokenTTL: 10 * time.Minute, SessionTTL: time.Hour,
			MaxConcurrentSessions: 1024,
			HandshakeTimeout:      DefaultHandshakeTimeout,
		},
		RateLimit: RateLimit{
			TimeWindow: defaultRateLimitWindow,
			Quota:      defaultRateLimitQuota,
			MaxEntries: defaultRateLimitMaxEntries,
		},
	}
	md, err := toml.Decode(string(data), &cfg)
	if err != nil {
		// TOML diagnostics can reproduce the offending secret.
		return Config{}, errors.New("invalid relay configuration")
	}
	if len(md.Undecoded()) > 0 {
		return Config{}, ErrUnknownKey
	}
	// Reject case aliases, including a second spelling of access.
	for _, key := range md.Keys() {
		if key.String() != strings.ToLower(key.String()) {
			return Config{}, ErrUnknownKey
		}
	}
	if cfg.Server.Version != 3 || cfg.Validate() != nil || !cfg.validService() {
		return Config{}, errors.New("invalid v3 service settings")
	}
	if cfg.Server.DataDir == "" {
		cfg.Server.DataDir, err = DefaultDataDir()
		if err != nil {
			return Config{}, err
		}
	}
	key := cfg.Server.AccessKey
	cfg.Server.AccessKey = nil
	switch {
	case cfg.Server.Mode == "public" && key == nil:
		cfg.Access = relayleg.PublicAccess()
	case cfg.Server.Mode == "private" && key != nil && cfg.hasRelay():
		if cfg.exposesKey(*key) {
			return Config{}, errors.New("relay access key must be separate")
		}
		cfg.Access, err = relayleg.PrivateAccess(*key)
		if err != nil {
			return Config{}, err
		}
	default:
		return Config{}, errors.New("invalid relay access policy")
	}
	return cfg, nil
}
