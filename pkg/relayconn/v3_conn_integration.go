//go:build kamune_v3_integration

package relayconn

import (
	"context"
	"net"
	"os"
	"sync"
	"time"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/invitation"
	"github.com/kamune-org/kamune/internal/relaywire"
	"github.com/kamune-org/kamune/pkg/relayconn/relayleg"
)

// One registered leg. The read pump keeps the first reusable Message
// in order, and hands off a one-time listener on Matched alone.
type V3TestConn struct {
	ctx                           context.Context
	err                           error
	records                       relayleg.V3TestRecords
	grant                         *engine.V3TestRelayGrant
	cancel                        context.CancelFunc
	lost                          chan struct{}
	in                            chan []byte
	ready, changed                chan struct{}
	timer, writer                 *time.Timer
	readEnd, writeEnd, at, cutoff time.Time
	ttl, session                  time.Duration
	mu, writeMu                   sync.Mutex
	expiry                        uint64
	accepted, writing             bool
}

func newV3TestConn(
	setup context.Context, r relayleg.V3TestRecords, g *engine.V3TestRelayGrant,
	lost chan struct{}, ack relaywire.Registered,
) *V3TestConn {
	// The setup context has ended. Only the active grant and the
	// exact peer owner can end this leg now.
	ctx, cancel := context.WithCancel(context.WithoutCancel(setup))
	c := &V3TestConn{
		ctx: ctx, cancel: cancel, records: r, grant: g, lost: lost,
		in:    make(chan []byte, 8),
		ready: make(chan struct{}), changed: make(chan struct{}),
		expiry:  ack.Expiry,
		ttl:     time.Duration(ack.TTL) * time.Second,
		session: time.Duration(ack.SessionTTL) * time.Second,
	}
	if g.Mode() == relaywire.Join {
		c.at = g.Registered()
		c.accepted = true
		close(c.ready)
	} else if end := g.OfferEnd(); !end.IsZero() {
		c.mu.Lock()
		c.arm(end)
		c.mu.Unlock()
	}
	go func() {
		select {
		case <-g.Done():
			c.stop(net.ErrClosed)
		case <-ctx.Done():
		}
	}()
	go c.pump()
	return c
}

func (c *V3TestConn) InvitationExpiry() uint64 {
	return c.expiry
}

func (c *V3TestConn) TTL() time.Duration        { return c.ttl }
func (c *V3TestConn) SessionTTL() time.Duration { return c.session }
func (c *V3TestConn) MaxFrameSize() int         { return relaywire.MaxMessage }
func (c *V3TestConn) Registered() time.Time     { return c.grant.Registered() }
func (c *V3TestConn) Done() <-chan struct{}     { return c.lost }
func (c *V3TestConn) Inviter() ([32]byte, bool) { return c.grant.Inviter() }
func (c *V3TestConn) Share() (string, error)    { return c.grant.Share() }

// The invitation deadline ends on Matched. From that instant, or the
// first reusable Message, the listener enforces the initial RFC007
// admission deadline until the peer reader takes responsibility.
func (c *V3TestConn) arm(end time.Time) {
	if c.timer != nil {
		c.timer.Stop()
	}
	c.cutoff = end
	c.timer = time.AfterFunc(time.Until(end), func() {
		c.mu.Lock()
		if !c.cutoff.Equal(end) || time.Now().Before(end) {
			c.mu.Unlock()
			return
		}
		err := os.ErrDeadlineExceeded
		if c.at.IsZero() {
			err = invitation.ErrExpired
		}
		c.stopLocked(err)
	})
}

func (c *V3TestConn) Accept(ctx context.Context) (time.Time, error) {
	select {
	case <-ctx.Done():
	case <-c.lost:
	case <-c.ready:
	}
	c.mu.Lock()
	if c.err != nil {
		err := c.err
		c.mu.Unlock()
		return time.Time{}, err
	}
	if c.accepted {
		c.mu.Unlock()
		return time.Time{}, relaywire.ErrFrame
	}
	if err := ctx.Err(); err != nil {
		c.stopLocked(err)
		return time.Time{}, err
	}
	if !time.Now().Before(c.cutoff) {
		c.stopLocked(os.ErrDeadlineExceeded)
		return time.Time{}, os.ErrDeadlineExceeded
	}
	c.accepted = true
	at := c.at
	c.mu.Unlock()
	return at, nil
}

// Err reports the original terminal cause without starting a second
// reader. A peer can retire an idle session on Done, distinguishing
// transport loss from failed record authentication or malformed input.
func (c *V3TestConn) Err() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.err
}

func (c *V3TestConn) stop(err error) {
	c.mu.Lock()
	c.stopLocked(err)
}

func (c *V3TestConn) stopLocked(err error) {
	if c.err != nil {
		c.mu.Unlock()
		return
	}
	c.err = err
	close(c.lost)
	c.cancel()
	if c.timer != nil {
		c.timer.Stop()
	}
	if c.writer != nil {
		c.writer.Stop()
	}
	c.mu.Unlock()
	c.records.Close()
	c.grant.Close()
}

func (c *V3TestConn) Close() error {
	c.stop(net.ErrClosed)
	// Join the exact in-flight write after interrupting its carrier.
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return nil
}

func (c *V3TestConn) pump() {
	for {
		f, err := readV3(c.ctx, c.records)
		if err == nil {
			err = c.dispatch(f)
		}
		if err != nil {
			c.stop(err)
			return
		}
	}
}

func (c *V3TestConn) dispatch(f relaywire.Frame) error {
	now, err := c.grant.Check()
	if err != nil {
		return err
	}
	switch v := f.(type) {
	case relaywire.Ping:
		return c.write(relaywire.Pong{})
	case relaywire.Pong:
		return nil
	case relaywire.Matched:
		c.mu.Lock()
		defer c.mu.Unlock()
		if !c.at.IsZero() || c.err != nil {
			return relaywire.ErrFrame
		}
		at, err := c.grant.Matched(v)
		if err != nil {
			return err
		}
		c.at = at
		c.arm(at.Add(10 * time.Second))
		close(c.ready)
		return nil
	case relaywire.Message:
		c.mu.Lock()
		if c.at.IsZero() {
			if c.grant.Use() != relaywire.Reusable || c.err != nil {
				c.mu.Unlock()
				return relaywire.ErrFrame
			}
			c.at = now
			c.arm(now.Add(10 * time.Second))
			close(c.ready)
		}
		c.mu.Unlock()
		select {
		case c.in <- v.Data:
			return nil
		case <-c.lost:
			return net.ErrClosed
		}
	default:
		return relaywire.ErrFrame
	}
}

func (c *V3TestConn) ReadBytes() ([]byte, error) {
	for {
		c.mu.Lock()
		if c.err != nil {
			err := c.err
			c.mu.Unlock()
			return nil, err
		}
		if !c.accepted {
			c.mu.Unlock()
			return nil, relaywire.ErrFrame
		}
		if c.timer != nil {
			if !time.Now().Before(c.cutoff) {
				c.stopLocked(os.ErrDeadlineExceeded)
				return nil, os.ErrDeadlineExceeded
			}
			c.timer.Stop()
			c.timer, c.cutoff = nil, time.Time{}
		}
		end, changed := c.readEnd, c.changed
		c.mu.Unlock()
		var timeout <-chan time.Time
		var timer *time.Timer
		if !end.IsZero() {
			if !time.Now().Before(end) {
				return nil, os.ErrDeadlineExceeded
			}
			timer = time.NewTimer(time.Until(end))
			timeout = timer.C
		}
		var data []byte
		select {
		case <-timeout:
		case <-changed:
		case <-c.lost:
		case data = <-c.in:
		}
		if timer != nil {
			timer.Stop()
		}
		if data != nil {
			if _, err := c.grant.Check(); err != nil {
				if cause := c.Err(); cause != nil {
					return nil, cause
				}
				return nil, net.ErrClosed
			}
			return data, nil
		}
	}
}

func (c *V3TestConn) WriteBytes(b []byte) error {
	if len(b) == 0 || len(b) > relaywire.MaxMessage {
		return relaywire.ErrFrame
	}
	return c.write(relaywire.Message{Data: b})
}

func (c *V3TestConn) write(f relaywire.Frame) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	c.mu.Lock()
	if c.err != nil {
		err := c.err
		c.mu.Unlock()
		return err
	}
	if _, msg := f.(relaywire.Message); msg && !c.accepted {
		c.mu.Unlock()
		return relaywire.ErrFrame
	}
	if !c.writeEnd.IsZero() && !time.Now().Before(c.writeEnd) {
		c.mu.Unlock()
		return os.ErrDeadlineExceeded
	}
	c.writing = true
	c.armWrite()
	c.mu.Unlock()
	_, err := c.grant.Check()
	if err == nil {
		err = writeV3(c.ctx, c.records, f)
	}
	c.mu.Lock()
	c.writing = false
	c.armWrite()
	if c.err != nil {
		err = c.err
	}
	c.mu.Unlock()
	if err != nil {
		c.stop(err)
	}
	return err
}

func (c *V3TestConn) armWrite() {
	if c.writer != nil {
		c.writer.Stop()
		c.writer = nil
	}
	if !c.writing || c.writeEnd.IsZero() {
		return
	}
	end := c.writeEnd
	c.writer = time.AfterFunc(time.Until(end), func() {
		c.mu.Lock()
		if c.writing && c.writeEnd.Equal(end) {
			c.stopLocked(os.ErrDeadlineExceeded)
			return
		}
		c.mu.Unlock()
	})
}

func (c *V3TestConn) SetDeadline(end time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err != nil {
		return net.ErrClosed
	}
	c.readEnd, c.writeEnd = end, end
	close(c.changed)
	c.changed = make(chan struct{})
	c.armWrite()
	return nil
}

func (c *V3TestConn) SetWriteDeadline(end time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err != nil {
		return net.ErrClosed
	}
	c.writeEnd = end
	c.armWrite()
	return nil
}
