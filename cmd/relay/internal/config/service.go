package config

import (
	"math"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/kamune-org/kamune/internal/serviceaddr"
)

// A pasted access key could otherwise be published as part of a WS
// path, or appear in a bind, proxy or certificate diagnostic.
func (c Config) exposesKey(key string) bool {
	for _, field := range []string{
		c.Server.DataDir, c.Server.ClientIPHeader, c.Diagnose.Address,
		c.TCP.Address, c.TLS.Address, c.WS.Address, c.WSS.Address,
		c.TLS.CertFile, c.TLS.KeyFile, c.WSS.CertFile, c.WSS.KeyFile,
	} {
		if strings.Contains(field, key) {
			return true
		}
	}
	for _, route := range c.Server.Endpoints {
		if strings.Contains(route, key) {
			return true
		}
	}
	return false
}

func (c Config) hasRelay() bool {
	return c.TCP.Enabled || c.TLS.Enabled || c.WS.Enabled || c.WSS.Enabled
}

func (c Config) validService() bool {
	if c.Broker.Enabled {
		a, err := netip.ParseAddrPort(c.Broker.Address)
		if err != nil || !a.Addr().Is4() || a.Addr().IsUnspecified() ||
			a.Addr().IsMulticast() || c.Broker.RegistrationTTL < 20*time.Second ||
			c.Broker.RegistrationTTL > time.Hour {
			return false
		}
	} else if !c.hasRelay() {
		return false
	}
	s, r := c.Session, c.RateLimit
	for _, d := range []time.Duration{s.TokenTTL, s.SessionTTL} {
		if d%time.Second != 0 || d/time.Second > math.MaxUint32 {
			return false
		}
	}
	if s.MaxConcurrentSessions > 10000 || s.MaxMessageSize != 0 ||
		s.HandshakeTimeout != DefaultHandshakeTimeout || r.Disabled ||
		r.Quota > 100000 || r.MaxEntries < 1 || r.MaxEntries > 100000 {
		return false
	}
	_, err := c.Addresses()
	return err == nil
}

// Addresses returns unpinned public routes. A reverse proxy may
// advertise WSS over a WS listener. A wildcard bind requires an
// explicit published route instead of an unusable sharing address.
func (c Config) Addresses() ([]serviceaddr.Address, error) {
	list := c.Server.Endpoints
	if len(list) == 0 {
		for _, v := range []struct {
			scheme, address string
			enabled         bool
		}{
			{"tcp", c.TCP.Address, c.TCP.Enabled},
			{"tls", c.TLS.Address, c.TLS.Enabled},
			{"ws", c.WS.Address, c.WS.Enabled},
			{"wss", c.WSS.Address, c.WSS.Enabled},
			{"udp", c.Broker.Address, c.Broker.Enabled},
		} {
			if v.enabled {
				list = append(list, v.scheme+"://"+v.address)
			}
		}
	}
	var out []serviceaddr.Address
	var relay, broker bool
	for _, text := range list {
		role := serviceaddr.Relay
		if strings.HasPrefix(text, "udp://") {
			role = serviceaddr.Broker
		}
		addr, err := serviceaddr.Parse(text, role, serviceaddr.Manual)
		if err != nil {
			return nil, err
		}
		_, pin := addr.Constraint()
		u, err := url.Parse(addr.String())
		if err != nil || pin {
			return nil, serviceaddr.ErrEndpoint
		}
		if ip, err := netip.ParseAddr(u.Hostname()); err == nil &&
			(ip.IsUnspecified() || ip.IsMulticast()) {
			return nil, serviceaddr.ErrEndpoint
		}
		if _, err = addr.Shared([32]byte{}); err != nil {
			return nil, err
		}
		relay = relay || role == serviceaddr.Relay
		broker = broker || role == serviceaddr.Broker
		out = append(out, addr)
	}
	if relay != c.hasRelay() || broker != c.Broker.Enabled {
		return nil, serviceaddr.ErrEndpoint
	}
	return out, nil
}
