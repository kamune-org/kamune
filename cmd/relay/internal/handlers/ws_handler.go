package handlers

import (
	"bufio"
	"net"
	"net/http"
	"time"
)

// clearingHijacker clears the deadlines of the connection it hijacks. The
// server's read and write timeouts are for the HTTP request, and
// http.Hijacker leaves any it set on the connection to the caller. Once
// upgraded, the handshake timer bounds registration and the session
// manager's TTLs bound the session.
type clearingHijacker struct{ http.ResponseWriter }

func (w clearingHijacker) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, brw, err := http.NewResponseController(w.ResponseWriter).Hijack()
	if err != nil {
		return nil, nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, brw, nil
}
