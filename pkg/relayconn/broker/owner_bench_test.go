package broker

import (
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// Exercise the client limit without charging the service registry.
// Install grants from fresh protected records on a prepared channel.
// Time only the simultaneous renewal handoffs. Use -benchtime=1x.
func BenchmarkV3OwnerRenewals(b *testing.B) {
	for b.Loop() {
		b.StopTimer()
		a := require.New(b)
		r, clock := registryV3(b, registryCapsV3())
		l := ownV3(b, joinRegistryV3(b, r, clock, clientAddrV3), v3Listen)
		o := l.owner
		start := heldHistoryV3()
		for i := range v3HandleLimit {
			h, _, err := o.begin(l.intent(b, listenerV3(i+1)))
			a.NoError(err)
			a.ErrorIs(o.cancel(h), errV3Uncertain)
		}
		receipts := heldHistoryV3()
		for i := range v3HandleLimit {
			h, _, err := o.begin(l.intent(b, listenerV3(i+1+v3HandleLimit)))
			a.NoError(err)
			grant := examplesV3()[3].op
			grant.v3Tuple = o.live[h.create].change.reg.assoc.register.v3Tuple
			grant.ref.value[1] = byte(i)
			_, err = o.receive(o.route, l.fakeReply(b, grant, v3Reuse))
			a.NoError(err)
		}
		a.Len(o.live, v3HandleLimit)
		a.Len(o.late, v3HandleLimit)
		held := heldHistoryV3()
		b.ReportMetric(float64(held-receipts)/1024, "live-KiB")
		b.ReportMetric(float64(receipts-start)/1024, "receipts-KiB")
		clock.move(30 * time.Second)
		b.StartTimer()
		for range v3HandleLimit {
			packet, _, err := o.step()
			if err != nil || len(packet.wire) == 0 {
				b.Fatal("no renewal")
			}
		}
		b.StopTimer()
		a.EqualValues(3*v3HandleLimit, o.c.tx.records)
		a.Empty(o.late)
		runtime.KeepAlive(l)
		b.StartTimer()
	}
}
