//go:build !kamune_v3_profile || kamune_v3_integration

package invitation

import (
	"context"
	"sync"
	"time"

	"github.com/kamune-org/kamune/internal/serviceaddr"
)

// Keep the bearer and the original elapsed-time limit together across
// a local approval dialog. The display value has no redemption rights.
type V3Preview struct {
	secret
	d  *deadline
	p  payload
	mu sync.Mutex
}

type V3Summary struct {
	Until    time.Time
	Endpoint serviceaddr.Endpoint
	Inviter  [32]byte
	Expires  uint64
}

func V3Inspect(text string, now time.Time) (
	*V3Preview, V3Summary, error,
) {
	var zero V3Summary
	c := &timeline{start: now}
	p, d, err := parseLink(text, c.at(now))
	defer p.discard()
	if err != nil {
		return nil, zero, err
	}
	end, err := (Window{d: d}).Until(now)
	if err != nil {
		return nil, zero, err
	}
	return &V3Preview{p: p, d: d}, V3Summary{
		Endpoint: p.endpoint, Inviter: p.inviter, Expires: p.window.expiry,
		Until: end,
	}, nil
}

type previewKey struct{}

func (v *V3Preview) Bind(ctx context.Context) context.Context {
	return context.WithValue(ctx, previewKey{}, v)
}

func (v *V3Preview) Discard() {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.p.discard()
	v.d = nil
}

func imported(ctx context.Context, text string, now time.Time) (
	payload, *deadline, error,
) {
	v, _ := ctx.Value(previewKey{}).(*V3Preview)
	if v == nil {
		return parseLink(text, (&timeline{start: now}).at(now))
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	p, d := v.p, v.d
	v.p.discard()
	v.d = nil
	if text != "" || d == nil {
		return payload{}, nil, ErrLink
	}
	if _, err := (Window{d: d}).Until(now); err != nil {
		return payload{}, nil, err
	}
	return p, d, nil
}
