//go:build !kamune_v3_profile || kamune_v3_integration

package peer

import (
	"context"
	"errors"
	"os"
	"sync/atomic"
	"time"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/pkg/attest"
	"github.com/kamune-org/kamune/pkg/relayconn"
)

// Keep one ledger owner, verifier contract and chat implementation
// across the service drivers. All relay listener legs for the
// owner share one addressless admission pool, including renewals.
type relayPeers struct {
	V3BrokerPeers
	services engine.V3Relays
	pool     *admission
	client   relayconn.V3Client
}

func openRelayPeers(
	ctx context.Context, store engine.V3Owner, client relayconn.V3Client,
) (*relayPeers, error) {
	b, err := V3OpenPairingBrokerPeers(ctx, store)
	if err != nil {
		return nil, err
	}
	pool := newAdmission(initialBudgets())
	return &relayPeers{b, store.Relays(), pool, client}, nil
}

func (b *relayPeers) close() error {
	b.pool.shutdown()
	return b.Close()
}

// A Message contains exactly one peer frame, without a stream prefix.
// Read deadlines before delivery consume no part of a peer frame.
type relayCarrier struct {
	*relayconn.V3Conn
	origin engine.V3RelayOrigin
}

func (b *relayPeers) connect(
	ctx context.Context, setup engine.V3RelaySetup,
	token engine.V3RelayToken,
) (relayCarrier, error) {
	defer setup.Cancel()
	//nolint:contextcheck // The setup ticket carries the bounded wire context.
	conn, prompt, err := b.client.Connect(setup, token)
	if err != nil {
		prompt.Cancel()
		return relayCarrier{}, err
	}
	if err = peerpin.CheckContext(ctx); err != nil {
		return relayCarrier{}, errors.Join(err, conn.Close())
	}
	return relayCarrier{conn, setup.Origin()}, nil
}

func (w relayCarrier) readFrame(accept func(int) bool) ([]byte, error) {
	raw, err := w.ReadBytes()
	if err != nil {
		if errors.Is(err, os.ErrDeadlineExceeded) && w.Err() == nil {
			return nil, errors.Join(ErrIdle, err)
		}
		return nil, err
	}
	if !accept(len(raw)) {
		return nil, ErrFrame
	}
	return raw, nil
}

func (w relayCarrier) writeFrame(raw []byte) (int, error) {
	if err := w.WriteBytes(raw); err != nil {
		return 0, err
	}
	return len(raw), nil
}

// The application need not be reading when a carrier dies. Only the
// winning retirement publishes a drop, with its exact terminal cause.
func (w relayCarrier) chat(r directResult) V3BrokerChat {
	go func() {
		select {
		case <-r.done:
		case <-w.Done():
			r.mu.Lock()
			cleanup := r.wireFailureLocked(w.Err())
			r.mu.Unlock()
			cleanup()
		}
	}()
	return V3BrokerChat{r: r.records, id: r.id, reading: new(atomic.Bool)}
}

// Cancel a blocked verification promptly without replacing an I/O
// failure in the handshake driver with a caller cancellation.
func (w relayCarrier) verify(check verifier) verifier {
	return func(parent context.Context, c comparison) error {
		ctx, cancel := context.WithCancel(parent)
		defer cancel()
		go func() {
			select {
			case <-ctx.Done():
			case <-w.Done():
				cancel()
			}
		}()
		if err := w.Err(); err != nil {
			return err
		}
		if err := check(ctx, c); err != nil {
			return err
		}
		return w.Err()
	}
}

type relayResult struct {
	chat V3BrokerChat
	err  error
}

func (b *relayPeers) offer(
	ctx context.Context, target engine.V3RelayTarget,
	deployment, expected attest.PublicIdentity, expiry uint64,
	verify V3BrokerVerifier, advertised *engine.V3RelayOrigin,
	ready func(uint64, func() (string, error)) error,
) (<-chan relayResult, error) {
	q, err := b.begin(ctx, listener, expected, verify)
	if err != nil {
		return nil, err
	}
	//nolint:contextcheck // begin derives the owner-cancellable child of ctx.
	setup, err := b.services.IssueAt(
		q.x.ctx, target, deployment, expiry, advertised,
	)
	if err != nil {
		return nil, errors.Join(err, q.release())
	}
	conn, err := b.connect(ctx, setup, nil)
	if err != nil {
		return nil, errors.Join(err, q.release())
	}
	if err := ready(conn.InvitationExpiry(), conn.Share); err != nil {
		return nil, errors.Join(err, conn.Close(), q.release())
	}
	results := make(chan relayResult, 1)
	go func() {
		r, err := q.listenRelay(conn, b.pool)
		results <- relayResult{r, errors.Join(err, q.release())}
		close(results)
	}()
	return results, nil
}

func (b *relayPeers) redeem(
	ctx context.Context, target engine.V3RelayTarget,
	deployment, expected attest.PublicIdentity, link string,
	verify V3BrokerVerifier,
) (_ V3BrokerChat, err error) {
	var zero V3BrokerChat
	q, err := b.begin(ctx, dialer, expected, verify)
	if err != nil {
		return zero, err
	}
	defer func() { err = errors.Join(err, q.release()) }()
	//nolint:contextcheck // begin derives the owner-cancellable child of ctx.
	setup, err := b.services.Redeem(q.x.ctx, target, deployment, q.expected, link)
	if err != nil {
		return zero, err
	}
	conn, err := b.connect(ctx, setup, nil)
	if err != nil {
		return zero, err
	}
	digest, ok := conn.Inviter()
	if !ok {
		return zero, errors.Join(ErrAssociation, conn.Close())
	}
	return q.dialRelay(conn, path{}.withDigest(digest))
}

func (q *brokerPeerOrder) relayPolicy(w relayCarrier, route path) policy {
	if q.expected != (attest.PublicIdentity{}) {
		route = route.withPeers(q.expected)
	}
	p := q.policy(route)
	p.verify = w.verify(p.verify)
	return p
}

// A dropped relay also withdraws an outstanding recovery question.
// acceptPeer still compares a verified generation after refusal.
func (w relayCarrier) checkOptions(x *setup) directOptions {
	opts := x.checkOptions()
	if approve := opts.approve; approve != nil {
		opts.approve = func(ctx context.Context, c comparison, k approvalKind) error {
			return w.verify(func(child context.Context, peer comparison) error {
				return approve(child, peer, k)
			})(ctx, c)
		}
	}
	return opts
}

func (q *brokerPeerOrder) listenRelay(
	w relayCarrier, pool *admission,
) (V3BrokerChat, error) {
	at, err := w.Accept(q.x.ctx)
	if err != nil {
		return V3BrokerChat{}, errors.Join(err, w.Close())
	}
	s, err := pool.enter(q.x.ctx, incoming{
		start: at, oneTime: true, wire: w, policy: q.relayPolicy(w, path{}),
	})
	if err != nil {
		return V3BrokerChat{}, err
	}
	result, err := q.x.acceptPeer(s, w.checkOptions(q.x))
	if err == nil {
		err = w.SetDeadline(time.Time{})
	}
	err = errors.Join(err, s.release(err == nil))
	return q.finishRelay(w, result, err)
}

func (q *brokerPeerOrder) dialRelay(
	w relayCarrier, route path,
) (V3BrokerChat, error) {
	ctx := q.x.ctx
	end, _ := ctx.Deadline()
	closed := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { _ = w.Close(); close(closed) })
	result, err := q.handshakeRelay(w, route, end)
	if !stop() {
		<-closed
		err = errors.Join(err, ctx.Err())
	}
	if err == nil {
		err = w.SetDeadline(time.Time{})
	}
	return q.finishRelay(w, result, err)
}

func (q *brokerPeerOrder) handshakeRelay(
	w relayCarrier, route path, end time.Time,
) (directResult, error) {
	p, first, err := q.relayPolicy(w, route).start(q.x.ctx)
	if err != nil {
		return directResult{}, err
	}
	defer p.discard()
	v, err := framedResponder(p, w, first, w.Registered(), end)
	if err != nil {
		return directResult{}, err
	}
	defer v.h.discard()
	return q.x.dialVerified(v, w, w.checkOptions(q.x))
}

func (q *brokerPeerOrder) finishRelay(
	w relayCarrier, r directResult, err error,
) (V3BrokerChat, error) {
	if err == nil {
		err = peerpin.CheckContext(q.x.ctx)
	}
	if err != nil {
		if r.recordState != nil {
			r.interrupt()
		}
		return V3BrokerChat{}, errors.Join(err, w.Close())
	}
	return w.chat(r), nil
}
