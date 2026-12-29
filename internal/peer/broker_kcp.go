package peer

import (
	"errors"
	"maps"
	"time"

	"github.com/xtaci/kcp-go/v5"

	"github.com/kamune-org/kamune/internal/udppath"
)

// BrokerSnapshot freezes the local listener constraints at admission.
// Preserve a present empty set, a present zero digest and the generation.
// The live owner still has to check current trust and generation.
func (a association) BrokerSnapshot() (association, bool) {
	if !a.bound(listener) {
		return association{}, false
	}
	a.expected.allowed = maps.Clone(a.expected.allowed)
	return a, true
}

// Keep the association with the stream, including through listener
// shutdown. The transport close here interrupts I/O. Only the session
// owner can send or recognize an authenticated peer close.
type brokerStream struct {
	wire  stream
	start time.Time
	path  path
}

func acceptBrokerKCP(
	l *udppath.BrokerListener[association],
) (brokerStream, error) {
	p, snapshot, err := l.Accept()
	if err != nil {
		return brokerStream{}, err
	}
	return openBrokerKCP(p, snapshot)
}

// One KCP session on the exact path on either side. The private
// association travels with the stream, independent of signaling.
func openBrokerKCP(
	p *udppath.Path, snapshot association,
) (brokerStream, error) {
	start := time.Now()
	w, err := openPathKCP(p)
	if err != nil {
		return brokerStream{}, err
	}
	return brokerStream{
		wire: w, start: start,
		path: brokerPath(p.RemoteAddr(), true, snapshot),
	}, nil
}

// The KCP session owns exactly one path. Install the session and its
// packet limits before releasing any queued datagrams to its reader.
func openPathKCP(p *udppath.Path) (stream, error) {
	s, err := kcp.NewConn4(p.Conv(), p.RemoteUDPAddr(), nil, 0, 0, true, p)
	if err != nil {
		return stream{}, errors.Join(err, p.Close())
	}
	if !s.SetMtu(udppath.KCPMTU) {
		return stream{}, errors.Join(ErrState, s.Close())
	}
	s.SetACKNoDelay(true)
	p.Start()
	return stream{s}, nil
}

// A successful KCP write only queues the final record. Allow a bounded
// drain before closing the path, without delaying abrupt interruption.
func (s stream) lingerClose() {
	if k, ok := s.Conn.(*kcp.UDPSession); ok {
		time.Sleep(udppath.CloseLinger(k.GetSRTT()))
	}
}
