package snellv6

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	snell "github.com/sagernet/sing-snell"
	"github.com/sagernet/sing-snell/internal/eof"
	"github.com/sagernet/sing-snell/internal/reuse"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// notifyRecordReader ends the request when a value arrives on result.
type notifyRecordReader struct {
	reuse.RecordReader
	tracker *eof.TrackingReader
	entered chan struct{}
	result  chan error
}

func (r *notifyRecordReader) Read([]byte) (int, error) {
	close(r.entered)
	return 0, <-r.result
}

func (r *notifyRecordReader) NextRecord() (*buf.Buffer, error) {
	close(r.entered)
	err := <-r.result
	if err == nil {
		_, err = r.tracker.Read(make([]byte, 1))
	}
	return nil, err
}

func newNotifyConn(t *testing.T) (conn *serverReuseConn[struct{}], reader *notifyRecordReader, peer net.Conn) {
	t.Helper()
	local, peer := net.Pipe()
	t.Cleanup(func() { local.Close(); peer.Close() })
	tunnel := &reuse.Conn{Conn: local}
	tracker := &eof.TrackingReader{Reader: tunnel}
	reader = &notifyRecordReader{tracker: tracker, entered: make(chan struct{}), result: make(chan error, 1)}
	conn = &serverReuseConn[struct{}]{
		Conn:         tunnel,
		session:      &serverReuseSession[struct{}]{Conn: tunnel, transport: tracker, reader: reader},
		replyWritten: true,
		writeClosed:  true,
		completion:   make(chan struct{}),
	}
	return conn, reader, peer
}

func waitNotify(t *testing.T, signal <-chan struct{}, label string) {
	t.Helper()
	select {
	case <-signal:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for ", label)
	}
}

// Until the response has been completed, closing the logical connection must
// release a request read that the client never ends.
func TestServerReuseCloseInterruptsBlockedRead(t *testing.T) {
	conn, reader, peer := newNotifyConn(t)
	conn.writeClosed = false
	readDone := make(chan struct{})
	go func() { conn.Read(make([]byte, 1)); close(readDone) }()
	waitNotify(t, reader.entered, "request read")
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	peer.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := peer.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatal("tunnel is still open: ", err)
	}
	if !conn.aborted.Load() {
		t.Fatal("tunnel with an unfinished response remains reusable")
	}
	reader.result <- net.ErrClosed
	waitNotify(t, readDone, "read completion")
}

// pendingReadHandler completes the response and closes the logical connection
// while the request is still being read.
type pendingReadHandler struct {
	snell.Handler
	entered <-chan struct{}
	closed  chan error
}

func (h pendingReadHandler) NewConnectionEx(_ context.Context, conn net.Conn, _, _ M.Socksaddr, onClose N.CloseHandlerFunc) {
	go func() {
		_, err := conn.Read(make([]byte, 1))
		if errors.Is(err, io.EOF) {
			err = nil
		}
		onClose(err)
	}()
	<-h.entered
	_, err := conn.Write([]byte("response"))
	if err == nil {
		err = conn.(N.WriteCloser).CloseWrite()
	}
	if err == nil {
		err = conn.Close()
	}
	h.closed <- err
}

type pendingReadReader struct {
	*notifyRecordReader
	requests int
}

func (r *pendingReadReader) ReadRecord() (*buf.Buffer, error) {
	r.requests++
	return buf.As([]byte{snell.RequestVersion, snell.CommandPing, 0}), nil
}

// Once the response has been completed, Close leaves a pending request read to
// Serve: the tunnel takes the next request only if this one ends properly.
func TestServerReuseCloseLeavesPendingRead(t *testing.T) {
	for _, requestErr := range []error{io.EOF, io.ErrUnexpectedEOF} {
		t.Run(requestErr.Error(), func(t *testing.T) {
			tunnel := &boundaryTunnel{reuseCloseTunnel: reuseCloseTunnel{closed: make(chan struct{})}}
			tracker := &eof.TrackingReader{Reader: tunnel}
			reader := &pendingReadReader{notifyRecordReader: &notifyRecordReader{tracker: tracker, entered: make(chan struct{}), result: make(chan error, 1)}}
			handler := pendingReadHandler{entered: reader.entered, closed: make(chan error, 1)}
			service := &Service{psk: []byte("pending-read"), profile: NewProfile([]byte("pending-read")), handler: handler}
			session := &serverReuseSession[struct{}]{Conn: &reuse.Conn{Conn: tunnel}, service: service, transport: tracker, reader: reader}
			served := make(chan error, 1)
			go func() {
				served <- session.Serve(context.Background(), M.Socksaddr{}, nil, buf.New(), snell.Request{Command: snell.CommandConnectV2})
			}()
			select {
			case err := <-handler.closed:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("Close waited for the request read")
			}
			select {
			case <-tunnel.closed:
				t.Fatal("Close interrupted the request read")
			case err := <-served:
				t.Fatal("tunnel moved on during the request read: ", err)
			case <-time.After(50 * time.Millisecond):
			}
			reader.result <- requestErr
			var err error
			select {
			case err = <-served:
			case <-time.After(5 * time.Second):
				t.Fatal("tunnel did not continue after the request read")
			}
			if errors.Is(requestErr, io.EOF) {
				if err != nil || reader.requests != 1 {
					t.Fatalf("finished request: err=%v next requests=%d", err, reader.requests)
				}
			} else if err == nil || reader.requests != 0 {
				t.Fatalf("failed request: err=%v next requests=%d", err, reader.requests)
			}
			select {
			case <-tunnel.closed:
			default:
				t.Fatal("terminal tunnel was not closed")
			}
		})
	}
}

// While the response is still running, a client that goes away without ending
// its request must be reported, and the tunnel must not be reused.
func TestServerReuseNotifyCloseTruncatedRequest(t *testing.T) {
	conn, reader, peer := newNotifyConn(t)
	notified := make(chan struct{})
	conn.NotifyClose(func() { close(notified) })
	waitNotify(t, reader.entered, "request drain")
	peer.Close()
	reader.result <- nil
	waitNotify(t, notified, "close notification")
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	if !conn.aborted.Load() {
		t.Fatal("truncated request was treated as reusable")
	}
}

// Watching a finished request must neither consume the next request on the
// tunnel nor report an open tunnel as closed.
func TestServerReuseNotifyCloseKeepsNextRequest(t *testing.T) {
	conn, reader, peer := newNotifyConn(t)
	reader.result <- io.EOF
	if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatal(err)
	}
	notified := make(chan struct{})
	conn.NotifyClose(func() { close(notified) })
	go peer.Write([]byte("next"))
	time.Sleep(50 * time.Millisecond)
	select {
	case <-notified:
		t.Fatal("open tunnel reported as closed")
	default:
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	if conn.aborted.Load() {
		t.Fatal("finished request aborted the tunnel")
	}
	next := make([]byte, 4)
	if _, err := io.ReadFull(conn.session.transport, next); err != nil || string(next) != "next" {
		t.Fatalf("next request = %q, %v", next, err)
	}
}
