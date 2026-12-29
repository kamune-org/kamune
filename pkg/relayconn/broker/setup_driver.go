package broker

import (
	"context"
	"errors"
	"time"
)

func driveObservedFlight(
	ctx context.Context, e *socketEndpoint, x *setupTimer, wire [][]byte,
	confirm func() error, observe func(time.Time, error) error,
) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if len(wire) != 0 {
			until, err := x.deadline()
			if err != nil {
				return err
			}
			for _, raw := range wire {
				if x.gated && len(raw) >= headerSize && raw[5] == kindConfirm {
					if confirm == nil {
						return errTrust
					}
					if err = confirm(); err != nil {
						return err
					}
				}
				if err = e.writeBroker(ctx, until, raw); err != nil {
					return err
				}
				if err = ctx.Err(); err != nil {
					return err
				}
			}
			if err = x.written(); err != nil {
				return err
			}
		}
		var next time.Time
		var err error
		wire, next, err = x.poll()
		if err != nil {
			return err
		}
		if len(wire) != 0 {
			continue
		}
		wait, cancel := context.WithDeadline(ctx, next)
		packet, err := e.readBroker(wait)
		if observe != nil && err != nil {
			err = observe(next, err)
		}
		cancel()
		if errors.Is(err, context.DeadlineExceeded) {
			continue
		}
		if err != nil {
			return err
		}
		route := e.route
		route.remote = packet.from
		result, ready, err := x.accept(route, packet.data)
		if err != nil || ready || x.paused {
			return err
		}
		wire = result.wire
	}
}
