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
func BenchmarkOwnerRenewals(b *testing.B) {
	for b.Loop() {
		b.StopTimer()
		a := require.New(b)
		r, clock := testRegistry(b, registryCaps())
		l := own(b, joinRegistry(b, r, clock, clientAddr), roleListen)
		o := l.owner
		start := heldHistory()
		for i := range handleLimit {
			h, _, err := o.begin(l.intent(b, testListener(i+1)))
			a.NoError(err)
			a.ErrorIs(o.cancel(h), errUncertain)
		}
		receipts := heldHistory()
		for i := range handleLimit {
			h, _, err := o.begin(l.intent(b, testListener(i+1+handleLimit)))
			a.NoError(err)
			grant := examples()[3].op
			grant.opTuple = o.live[h.create].change.reg.assoc.register.opTuple
			grant.ref.value[1] = byte(i)
			_, err = o.receive(o.route, l.fakeReply(b, grant, useReusable))
			a.NoError(err)
		}
		a.Len(o.live, handleLimit)
		a.Len(o.late, handleLimit)
		held := heldHistory()
		b.ReportMetric(float64(held-receipts)/1024, "live-KiB")
		b.ReportMetric(float64(receipts-start)/1024, "receipts-KiB")
		clock.move(30 * time.Second)
		b.StartTimer()
		for range handleLimit {
			packet, _, err := o.step()
			if err != nil || len(packet.wire) == 0 {
				b.Fatal("no renewal")
			}
		}
		b.StopTimer()
		a.EqualValues(3*handleLimit, o.c.tx.records)
		a.Empty(o.late)
		runtime.KeepAlive(l)
		b.StartTimer()
	}
}
