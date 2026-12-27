package peer

import (
	"context"
	"errors"
	"log/slog"
	"math/rand/v2"
	"runtime"
	"slices"
	"sync"
	"time"

	"github.com/kamune-org/kamune/internal/admit"
	"github.com/kamune-org/kamune/internal/peerpin"
)

var (
	ErrAdmission = errors.New("peer admission full")
	ErrEvicted   = errors.New("peer handshake evicted")
	ErrShutdown  = errors.New("peer admission stopped")
)

const (
	waitBudget   = 10 * time.Second
	helloBudget  = 180 * time.Second
	verifyBudget = 150 * time.Second
	finishBudget = 30 * time.Second
)

type stage byte

const (
	waiting stage = iota + 1
	helloStage
	authenticated
	finishing
)

type budgets struct {
	wait, hello, auth, source        int
	hostRate, networkRate, totalRate admit.Rate
}

// Provisional for measurement. RFC007 does not fix the aggregate
// authenticated bound. No shipping listener uses these settings.
func initialBudgets() budgets {
	rate := 512 * runtime.GOMAXPROCS(0)
	return budgets{
		wait: 256, hello: 256, auth: 256, source: 16,
		hostRate:    admit.Rate{PerSecond: 8, Burst: 16},
		networkRate: admit.Rate{PerSecond: 32, Burst: 64},
		totalRate:   admit.Rate{PerSecond: float64(rate), Burst: rate * 2},
	}
}

// One owner for the entire listener, including addressless connections.
// Keep canceled attempts in active until the driver actually returns.
type admission struct {
	active               map[*slot]struct{}
	sources              map[string]int
	workers              chan struct{}
	host, network, total *admit.Limiter
	waiting, hello       []*slot
	cap                  budgets
	auth                 int
	mu                   sync.Mutex
	closed               bool
}

func newAdmission(b budgets) *admission {
	return &admission{
		cap: b, active: make(map[*slot]struct{}), sources: make(map[string]int),
		workers: make(chan struct{}, b.hello),
		host:    admit.NewLimiter(b.hostRate, 65536, nil),
		network: admit.NewLimiter(b.networkRate, 16384, nil),
		total:   admit.NewLimiter(b.totalRate, 1, nil),
	}
}

// The first-frame clock starts at the carrier event, before any queue
// delay. cutoff is an optional earlier discovery deadline. It must not
// also be the parent context's deadline. An on-time hello ends it.
type incoming struct {
	wire          carrier
	shared        *listenerRevision
	prebound      *reconnectSetup
	start, cutoff time.Time
	policy        policy
	revision      uint64
	oneTime       bool
}

type slot struct {
	ctx               context.Context
	cancel            context.CancelCauseFunc
	stop              func() bool
	timer             *time.Timer
	pool              *admission
	provisional       *provisionalHello
	err               error
	source, network   string
	deadline, handoff time.Time
	incoming
	closeOnce                         sync.Once
	stage                             stage
	counted, worker, confirmed, ended bool
}

func (a *admission) allowed(p path) (string, string, error) {
	var source string
	network := "addressless"
	if p.remote.IsValid() {
		source = admit.SourceKeyAddrPort(p.remote)
		if p.returnRoutable {
			network = admit.NetworkKeyAddrPort(p.remote)
		}
	}
	var level string
	switch {
	case source != "" && p.returnRoutable && !a.host.Allow(source):
		level = "source"
	case !a.network.Allow(network):
		level = "network"
	case !a.total.Allow(""):
		level = "global"
	default:
		return source, network, nil
	}
	slog.Debug("peer handshake rate limited", slog.String("level", level))
	return "", "", ErrAdmission
}

// Count the incoming network in the choice. Break ties uniformly and
// take the oldest incumbent in that network, within this stage only.
func victim(queue []*slot, network string) *slot {
	counts := map[string]int{network: 1}
	var most int
	for _, s := range queue {
		counts[s.network]++
		most = max(most, counts[s.network])
	}
	var chosen *slot
	var ties int
	for _, s := range queue {
		if counts[s.network] != most {
			continue
		}
		delete(counts, s.network)
		ties++
		if rand.IntN(ties) == 0 {
			chosen = s
		}
	}
	return chosen
}

// Ownership of the carrier transfers on entry. Each admitted driver
// calls release exactly once, including after eviction or shutdown.
func (a *admission) enter(ctx context.Context, in incoming) (*slot, error) {
	if in.wire == nil {
		return nil, ErrState
	}
	s, err := a.reserve(ctx, in)
	if err != nil {
		_ = in.wire.Close()
	}
	return s, err
}

func (a *admission) reserve(ctx context.Context, in incoming) (*slot, error) {
	end := in.start.Add(waitBudget)
	if !in.cutoff.IsZero() && in.cutoff.Before(end) {
		end = in.cutoff
	}
	source, network, err := a.allowed(in.policy.path)
	if err != nil {
		return nil, err
	}
	var dropped *slot
	a.mu.Lock()
	defer func() {
		a.mu.Unlock()
		if dropped != nil {
			dropped.close()
		}
	}()
	if a.closed {
		return nil, ErrShutdown
	}
	if err := in.checkShared(); err != nil {
		return nil, err
	}
	if err := peerpin.CheckContext(ctx); err != nil {
		return nil, err
	}
	now := time.Now()
	if now.Before(in.start) || !now.Before(end) {
		return nil, context.DeadlineExceeded
	}
	if len(a.active) >= a.cap.wait+a.cap.hello+a.cap.auth {
		return nil, ErrAdmission
	}
	counted := source != "" && in.policy.path.returnRoutable
	if counted && a.sources[source] >= a.cap.source {
		return nil, ErrAdmission
	}
	if len(a.waiting) >= a.cap.wait {
		if in.oneTime {
			return nil, ErrAdmission
		}
		dropped = victim(a.waiting, network)
		dropped.failLocked(ErrEvicted)
	}
	child, cancel := context.WithCancelCause(ctx)
	s := &slot{
		ctx: child, cancel: cancel, pool: a, incoming: in, source: source,
		network: network, counted: counted,
	}
	if counted {
		a.sources[source]++
	}
	a.active[s] = struct{}{}
	a.waiting = append(a.waiting, s)
	s.armLocked(waiting, end)
	s.stop = context.AfterFunc(child, func() { s.abort(context.Cause(child)) })
	return s, nil
}

func (s *slot) armLocked(next stage, end time.Time) {
	if s.timer != nil {
		s.timer.Stop()
	}
	s.stage, s.deadline = next, end
	s.timer = time.AfterFunc(time.Until(end), func() {
		s.pool.mu.Lock()
		expired := !s.ended && s.err == nil && !time.Now().Before(s.deadline)
		if expired {
			s.failLocked(context.DeadlineExceeded)
		}
		s.pool.mu.Unlock()
		if expired {
			s.close()
		}
	})
}

func (s *slot) liveLocked(expected stage, now time.Time) error {
	switch {
	case s.err != nil:
		return s.err
	case s.ended || s.stage != expected:
		return ErrState
	case !now.Before(s.deadline):
		return context.DeadlineExceeded
	default:
		return peerpin.CheckContext(s.ctx)
	}
}

func removeSlot(queue []*slot, s *slot) []*slot {
	if i := slices.Index(queue, s); i >= 0 {
		return slices.Delete(queue, i, i+1)
	}
	return queue
}

func (s *slot) unqueueLocked() {
	a := s.pool
	switch s.stage {
	case waiting:
		a.waiting = removeSlot(a.waiting, s)
	case helloStage:
		a.hello = removeSlot(a.hello, s)
	case authenticated, finishing: // never evict authenticated attempts
	}
}

func (s *slot) failLocked(cause error) {
	s.err = cause
	s.forgetUnknown()
	s.unqueueLocked()
	s.timer.Stop()
	s.cancel(cause)
}

func (s *slot) close() {
	s.closeOnce.Do(func() { _ = s.wire.Close() })
}

func (s *slot) abort(cause error) {
	a := s.pool
	a.mu.Lock()
	stop := !s.ended && s.err == nil
	if stop {
		s.failLocked(cause)
	}
	a.mu.Unlock()
	if stop {
		s.close()
	}
}

func (a *admission) shutdown() {
	a.mu.Lock()
	a.closed = true
	var stop []*slot
	for s := range a.active {
		if s.err == nil {
			s.failLocked(ErrShutdown)
			stop = append(stop, s)
		}
	}
	a.mu.Unlock()
	for _, s := range stop {
		s.close()
	}
}

// Successful handoff and shutdown are serialized. Only the driver may
// release its slot, after all work using the attempt has unwound.
func (s *slot) release(transfer bool) error {
	a := s.pool
	a.mu.Lock()
	if s.ended {
		a.mu.Unlock()
		return ErrState
	}
	err := s.err
	if transfer {
		err = s.liveLocked(finishing, time.Now())
		if err == nil && !s.confirmed {
			err = ErrState
		}
	}
	s.ended = true
	if s.releaseHello() && transfer && err == nil {
		err = ErrState
	}
	s.stop()
	s.timer.Stop()
	s.unqueueLocked()
	s.releaseWorkerLocked()
	if s.stage == authenticated || s.stage == finishing {
		a.auth--
	}
	if s.counted {
		a.sources[s.source]--
		if a.sources[s.source] == 0 {
			delete(a.sources, s.source)
		}
	}
	delete(a.active, s)
	a.mu.Unlock()
	s.cancel(context.Canceled)
	if !transfer || err != nil {
		s.close()
	}
	return err
}

func (s *slot) releaseWorkerLocked() {
	if s.worker {
		<-s.pool.workers
		s.worker = false
	}
}
