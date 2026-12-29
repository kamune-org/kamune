package config

import (
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// validConfig returns a config that passes Validate. Tests mutate
// individual fields to exercise specific failure modes.
func validConfig() Config {
	return Config{
		Server: Server{
			Password: "",
		},
		Diagnose: Diagnose{
			Enabled: true,
			Address: "127.0.0.1:0",
		},
		WS: WS{
			Enabled: true,
			Address: "127.0.0.1:0",
		},
		TCP: TCP{
			Enabled: true,
			Address: "127.0.0.1:0",
		},
		TLS: TLS{
			Enabled:  true,
			Address:  "127.0.0.1:0",
			CertFile: "",
			KeyFile:  "",
		},
		WSS: WSS{
			Enabled: false, // off by default in tests
			Address: "127.0.0.1:0",
		},
		Session: Session{
			TokenTTL:              5 * time.Minute,
			SessionTTL:            30 * time.Minute,
			HandshakeTimeout:      30 * time.Second,
			MaxConcurrentSessions: 100,
			MaxMessageSize:        65536,
		},
		RateLimit: RateLimit{
			// Disabled is false by default — rate limit is on.
			TimeWindow: time.Minute,
			Quota:      20,
		},
	}
}

func TestConfig_Validate_OK(t *testing.T) {
	if err := validConfig().Validate(); err != nil {
		t.Errorf("validConfig().Validate() = %v, want nil", err)
	}
}

func TestConfig_Validate_RejectsInvalidTrustedProxy(t *testing.T) {
	a := require.New(t)
	cfg := validConfig()
	cfg.Server.TrustedProxies = []string{"not-a-cidr"}
	err := cfg.Validate()
	a.Error(err)
	a.Contains(err.Error(), "trusted_proxies")
}

func TestConfig_Validate_ClientIPHeader(t *testing.T) {
	tests := []struct {
		header string
		ok     bool
	}{
		{header: "", ok: true},
		{header: "X-Forwarded-For", ok: true},
		{header: "cf-connecting-ip", ok: true},
		{header: "X-Real-IP", ok: true},
		{header: "X Forwarded For", ok: false},
		{header: "X-Forwarded-For:", ok: false},
		{header: "X-Forwarded-For\r\nX-Real-IP", ok: false},
	}
	for _, tc := range tests {
		t.Run(tc.header, func(t *testing.T) {
			a := require.New(t)
			cfg := validConfig()
			cfg.Server.ClientIPHeader = tc.header
			err := cfg.Validate()
			if tc.ok {
				a.NoError(err)
				return
			}
			a.Error(err)
			a.Contains(err.Error(), "client_ip_header")
		})
	}
}

func TestConfig_Validate_RejectsZeroMaxConns(t *testing.T) {
	cfg := validConfig()
	cfg.Session.MaxConcurrentSessions = 0
	err := cfg.Validate()
	if err == nil {
		t.Fatal("expected error for MaxConcurrentSessions=0, got nil")
	}
	if !strings.Contains(err.Error(), "max_concurrent_sessions") {
		t.Errorf("error = %v, want it to mention max_concurrent_sessions", err)
	}
}

func TestConfig_Validate_RejectsNegativeMaxConns(t *testing.T) {
	cfg := validConfig()
	cfg.Session.MaxConcurrentSessions = -1
	err := cfg.Validate()
	if err == nil {
		t.Fatal("expected error for MaxConcurrentSessions=-1, got nil")
	}
	if !strings.Contains(err.Error(), "max_concurrent_sessions") {
		t.Errorf("error = %v, want it to mention max_concurrent_sessions", err)
	}
}

func TestConfig_Validate_RejectsZeroTokenTTL(t *testing.T) {
	cfg := validConfig()
	cfg.Session.TokenTTL = 0
	err := cfg.Validate()
	if err == nil {
		t.Fatal("expected error for TokenTTL=0, got nil")
	}
	if !strings.Contains(err.Error(), "token_ttl") {
		t.Errorf("error = %v, want it to mention token_ttl", err)
	}
}

func TestConfig_Validate_RejectsNegativeTokenTTL(t *testing.T) {
	cfg := validConfig()
	cfg.Session.TokenTTL = -time.Second
	err := cfg.Validate()
	if err == nil {
		t.Fatal("expected error for negative TokenTTL, got nil")
	}
	if !strings.Contains(err.Error(), "token_ttl") {
		t.Errorf("error = %v, want it to mention token_ttl", err)
	}
}

func TestConfig_Validate_RejectsNegativeSessionTTL(t *testing.T) {
	cfg := validConfig()
	cfg.Session.SessionTTL = -time.Second
	err := cfg.Validate()
	if err == nil {
		t.Fatal("expected error for negative SessionTTL, got nil")
	}
	if !strings.Contains(err.Error(), "session_ttl") {
		t.Errorf("error = %v, want it to mention session_ttl", err)
	}
}

func TestConfig_Validate_AllowsZeroSessionTTL(t *testing.T) {
	cfg := validConfig()
	cfg.Session.SessionTTL = 0 // documented "no limit" mode
	if err := cfg.Validate(); err != nil {
		t.Errorf("0 = no limit should be allowed, got %v", err)
	}
}

// TestConfig_Validate_MaxMessageSize checks the bounds of
// max_message_size: a value too small for a full kamune frame breaks
// sessions, and a large one only costs memory.
func TestConfig_Validate_MaxMessageSize(t *testing.T) {
	tests := []struct {
		size    int
		wantErr bool
	}{
		{size: -1, wantErr: true},
		{size: 0},
		{size: 1024, wantErr: true},
		{size: 65535, wantErr: true},
		{size: MinMaxMessageSize},
		{size: 100_000},
		{size: MaxMaxMessageSize},
		{size: MaxMaxMessageSize + 1, wantErr: true},
		{size: 1 << 20, wantErr: true},
	}
	for _, tc := range tests {
		t.Run(fmt.Sprint(tc.size), func(t *testing.T) {
			a := require.New(t)
			cfg := validConfig()
			cfg.Session.MaxMessageSize = tc.size
			err := cfg.Validate()
			if !tc.wantErr {
				a.NoError(err)
				return
			}
			a.Error(err)
			a.Contains(err.Error(), "max_message_size")
		})
	}
}

func TestConfig_Validate_AllowsTLSWithoutCerts(t *testing.T) {
	a := require.New(t)
	cfg := validConfig()
	cfg.TLS.Enabled = true
	cfg.TLS.CertFile = ""
	cfg.TLS.KeyFile = ""
	a.NoError(cfg.Validate(),
		"empty cert/key paths should use the self-signed cert")
}

func TestConfig_Validate_AllowsTLSWithBothCertPaths(t *testing.T) {
	a := require.New(t)
	cfg := validConfig()
	cfg.TLS.Enabled = true
	cfg.TLS.CertFile = "assets/cert/server.crt"
	cfg.TLS.KeyFile = "assets/cert/server.key"
	a.NoError(cfg.Validate(), "both paths set should be allowed")
}

func TestConfig_Validate_RejectsTLSWithOnlyCertFile(t *testing.T) {
	a := require.New(t)
	cfg := validConfig()
	cfg.TLS.Enabled = true
	cfg.TLS.CertFile = "assets/cert/server.crt"
	cfg.TLS.KeyFile = ""
	err := cfg.Validate()
	a.Error(err, "expected error for half-configured TLS")
	a.Contains(err.Error(), "cert_file")
	a.Contains(err.Error(), "key_file")
}

func TestConfig_Validate_RejectsTLSWithOnlyKeyFile(t *testing.T) {
	a := require.New(t)
	cfg := validConfig()
	cfg.TLS.Enabled = true
	cfg.TLS.CertFile = ""
	cfg.TLS.KeyFile = "assets/cert/server.key"
	err := cfg.Validate()
	a.Error(err, "expected error for half-configured TLS")
	a.Contains(err.Error(), "cert_file")
	a.Contains(err.Error(), "key_file")
}

func TestConfig_Validate_IgnoresTLSWhenDisabled(t *testing.T) {
	a := require.New(t)
	cfg := validConfig()
	cfg.TLS.Enabled = false
	cfg.TLS.CertFile = ""
	cfg.TLS.KeyFile = "assets/cert/server.key"
	a.NoError(cfg.Validate(),
		"disabled TLS should skip cert_file/key_file check")
}

func TestConfig_Validate_AllowsWSSWithBothCertPaths(t *testing.T) {
	a := require.New(t)
	cfg := validConfig()
	cfg.WSS.Enabled = true
	cfg.WSS.CertFile = "assets/cert/server.crt"
	cfg.WSS.KeyFile = "assets/cert/server.key"
	a.NoError(cfg.Validate(), "both paths set should be allowed")
}

func TestConfig_Validate_AllowsWSSWithBothCertPathsEmpty(t *testing.T) {
	a := require.New(t)
	cfg := validConfig()
	cfg.WSS.Enabled = true
	cfg.WSS.CertFile = ""
	cfg.WSS.KeyFile = ""
	a.NoError(cfg.Validate(),
		"empty cert/key paths should use the self-signed cert")
}

func TestConfig_Validate_RejectsWSSWithOnlyCertFile(t *testing.T) {
	a := require.New(t)
	cfg := validConfig()
	cfg.WSS.Enabled = true
	cfg.WSS.CertFile = "assets/cert/server.crt"
	cfg.WSS.KeyFile = ""
	err := cfg.Validate()
	a.Error(err, "expected error for half-configured WSS")
	a.Contains(err.Error(), "cert_file")
	a.Contains(err.Error(), "key_file")
}

func TestConfig_Validate_RejectsWSSWithOnlyKeyFile(t *testing.T) {
	a := require.New(t)
	cfg := validConfig()
	cfg.WSS.Enabled = true
	cfg.WSS.CertFile = ""
	cfg.WSS.KeyFile = "assets/cert/server.key"
	err := cfg.Validate()
	a.Error(err, "expected error for half-configured WSS")
	a.Contains(err.Error(), "cert_file")
	a.Contains(err.Error(), "key_file")
}

func TestConfig_Validate_IgnoresWSSWhenDisabled(t *testing.T) {
	a := require.New(t)
	cfg := validConfig()
	cfg.WSS.Enabled = false
	cfg.WSS.CertFile = ""
	cfg.WSS.KeyFile = "assets/cert/server.key"
	a.NoError(cfg.Validate(), "disabled WSS should skip cert_file/key_file check")
}

func TestConfig_Validate_RateLimit_DefaultOnWhenSectionMissing(t *testing.T) {
	a := require.New(t)
	cfg := validConfig()
	cfg.RateLimit = RateLimit{}
	a.True(cfg.RateLimit.IsEnabled(), "zero-value RateLimit should have IsEnabled() == true")
}

func TestConfig_Validate_RateLimit_DefaultOnWhenKeyMissing(t *testing.T) {
	a := require.New(t)
	cfg := validConfig()
	cfg.RateLimit.Disabled = false
	a.True(cfg.RateLimit.IsEnabled(), "explicit false should have IsEnabled() == true")
}

func TestConfig_Validate_RateLimit_DisabledTrueTurnsOff(t *testing.T) {
	a := require.New(t)
	cfg := validConfig()
	cfg.RateLimit.Disabled = true
	a.False(cfg.RateLimit.IsEnabled(), "disabled = true should have IsEnabled() == false")
}

func TestConfig_Validate_RateLimit_DisabledFalseExplicitOn(t *testing.T) {
	a := require.New(t)
	cfg := validConfig()
	cfg.RateLimit.Disabled = false
	a.True(cfg.RateLimit.IsEnabled(), "disabled = false explicit should have IsEnabled() == true")
}

func TestConfig_Validate_RateLimitRejectsInvalidValues(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func(*Config)
		message string
	}{
		{
			name: "zero window",
			mutate: func(cfg *Config) {
				cfg.RateLimit.TimeWindow = 0
			},
			message: "time_window",
		},
		{
			name: "zero quota",
			mutate: func(cfg *Config) {
				cfg.RateLimit.Quota = 0
			},
			message: "quota",
		},
		{
			name: "negative max entries",
			mutate: func(cfg *Config) {
				cfg.RateLimit.MaxEntries = -1
			},
			message: "max_entries",
		},
		{
			name: "quota overflow",
			mutate: func(cfg *Config) {
				cfg.RateLimit.Quota = ^uint64(0)
			},
			message: "platform int",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			a := require.New(t)
			cfg := validConfig()
			tc.mutate(&cfg)
			err := cfg.Validate()
			a.Error(err)
			a.Contains(err.Error(), tc.message)
		})
	}
}

func TestConfig_Validate_RateLimitDisabledIgnoresValues(t *testing.T) {
	a := require.New(t)
	cfg := validConfig()
	cfg.RateLimit = RateLimit{Disabled: true, MaxEntries: -1}
	a.NoError(cfg.Validate())
}

func TestConfig_Validate_RejectsNoServersEnabled(t *testing.T) {
	a := require.New(t)
	cfg := validConfig()
	cfg.Diagnose.Enabled = false
	cfg.WS.Enabled = false
	cfg.TCP.Enabled = false
	cfg.TLS.Enabled = false
	cfg.WSS.Enabled = false
	err := cfg.Validate()
	a.Error(err, "expected error when no servers are enabled")
	a.Contains(err.Error(), "at least one server")
}

func TestNew_EnvVar(t *testing.T) {
	a := require.New(t)
	t.Setenv(EnvKey, `
[server]
version=3
access="public"
endpoints=["ws://example.org:18888/ws"]
[diagnose]
enabled = true
address = "0.0.0.0:19090"

[ws]
enabled = true
address = "0.0.0.0:18888"

[session]
token_ttl = "10m"
session_ttl = "1h"
max_concurrent_sessions = 500
`)
	cfg, err := New("")
	a.NoError(err)
	a.Equal("0.0.0.0:19090", cfg.Diagnose.Address)
	a.Equal("0.0.0.0:18888", cfg.WS.Address)
	a.Equal(10*time.Minute, cfg.Session.TokenTTL)
	a.Equal(time.Hour, cfg.Session.SessionTTL)
	a.Equal(500, cfg.Session.MaxConcurrentSessions)
	a.Equal(defaultRateLimitWindow, cfg.RateLimit.TimeWindow)
	a.Equal(defaultRateLimitQuota, cfg.RateLimit.Quota)
	a.Equal(defaultRateLimitMaxEntries, cfg.RateLimit.MaxEntries)
	a.Equal(DefaultClientIPHeader, cfg.Server.ClientIPHeader)
}

func TestNew_EnvVarEmpty(t *testing.T) {
	a := require.New(t)
	_, err := New("")
	a.Error(err)
	a.Contains(err.Error(), "env var not set")
}

func TestNew_FileOverridesEnvVar(t *testing.T) {
	a := require.New(t)
	t.Setenv(EnvKey, `
[diagnose]
enabled = true
address = "0.0.0.0:19090"
`)
	// When a file is explicitly provided, env var is ignored.
	// The file from assets is a known-good config.
	cfg, err := New("../../assets/config.toml")
	a.NoError(err)
	a.NotEmpty(cfg.WS.Address, "should load from file, not env")
}

func TestDefaultDataDir(t *testing.T) {
	a := require.New(t)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	base, err := os.UserConfigDir()
	a.NoError(err)
	dir, err := DefaultDataDir()
	a.NoError(err)
	a.Equal(filepath.Join(base, "kamune-relay-v3"), dir)

	if runtime.GOOS != "linux" {
		return
	}
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("HOME", "")
	_, err = DefaultDataDir()
	a.Error(err)
	a.Contains(err.Error(), "server.data_dir")
}

func TestNew_DataDir(t *testing.T) {
	a := require.New(t)
	t.Setenv(EnvKey, `
[server]
version=3
access="public"
data_dir = "/var/lib/kamune-relay"
[tcp]
enabled=true
address="127.0.0.1:7777"
`)
	cfg, err := New("")
	a.NoError(err)
	a.Equal("/var/lib/kamune-relay", cfg.Server.DataDir)
}

func TestServer_Level(t *testing.T) {
	tests := []struct {
		in      string
		want    slog.Level
		wantErr bool
	}{
		{in: "", want: slog.LevelInfo},
		{in: "debug", want: slog.LevelDebug},
		{in: "INFO", want: slog.LevelInfo},
		{in: "warn", want: slog.LevelWarn},
		{in: "error", want: slog.LevelError},
		{in: "verbose", wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.in, func(t *testing.T) {
			a := require.New(t)
			got, err := Server{LogLevel: tc.in}.Level()
			cfg := validConfig()
			cfg.Server.LogLevel = tc.in
			vErr := cfg.Validate()
			if tc.wantErr {
				a.Error(err)
				a.Contains(err.Error(), "server.log_level")
				a.Error(vErr)
				return
			}
			a.NoError(err)
			a.NoError(vErr)
			a.Equal(tc.want, got)
		})
	}
}

func TestNew_RejectsUnknownKeys(t *testing.T) {
	for _, text := range []string{
		"[server]\npasword='s3cret'",
		"[session]\npassword='s3cret'",
		"[server]\npassword=''",
		"[server]\nexpose_ip=false",
		"[http]\nenabled=true",
		"password='s3cret'",
		"[server]\nAccess='public'",
	} {
		t.Setenv(EnvKey, text)
		_, err := New("")
		a := require.New(t)
		a.ErrorIs(err, ErrUnknownKey)
		a.NotContains(err.Error(), "s3cret")
	}
}

// TestNew_ShippedConfigHasOnlyKnownKeys loads assets/config.toml, which
// New would reject if it had a key no setting has.
func TestNew_ShippedConfigHasOnlyKnownKeys(t *testing.T) {
	a := require.New(t)
	cfg, err := New("../../assets/config.toml")
	a.NoError(err)
	a.NoError(cfg.Validate())
}

// TestNew_ShippedConfigDefaults checks that the shipped config, which the
// docker image uses as is, keeps the broker off and the transports without
// TLS on loopback.
func TestNew_ShippedConfigDefaults(t *testing.T) {
	a := require.New(t)
	cfg, err := New("../../assets/config.toml")
	a.NoError(err)
	a.False(cfg.Broker.Enabled, "broker must be off by default")
	for name, addr := range map[string]string{
		"ws": cfg.WS.Address, "tcp": cfg.TCP.Address,
	} {
		host, _, err := net.SplitHostPort(addr)
		a.NoError(err, name)
		ip := net.ParseIP(host)
		a.NotNil(ip, name)
		a.True(ip.IsLoopback(), "%s must listen on loopback", name)
	}
}
