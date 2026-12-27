package peer

import "time"

// A single phase timer per wait. An expired phase with a timely
// candidate needs no further phase alarm. RFC007 admission and its
// handshake deadlines still bound the remaining candidate lifetime.
func (q *ownedSearch) awaitShared() waitResult {
	w := q.wait
	if w == nil {
		return waitStopped
	}
	t := w.route.table
	timer := time.NewTimer(time.Until(w.end))
	defer timer.Stop()
	alarm := timer.C
	for {
		select {
		case <-w.done:
			return w.result
		case <-alarm:
			alarm = nil
		case <-q.caller:
		case <-q.selection.owner:
		case <-q.selection.epoch:
		case <-q.selection.listen:
		case <-q.selection.shared.invalidated:
		}
		o := q.owner
		o.book.mu.Lock()
		switch {
		case !q.selection.shared.active():
			t.retire(w.route)
		case q.policyAt(o.now()) != nil:
			t.stop(w)
		default:
			t.expire(w)
		}
		o.book.mu.Unlock()
	}
}
