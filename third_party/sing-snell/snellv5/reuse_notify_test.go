package snellv5

import (
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing-snell/internal/eof"
	"github.com/sagernet/sing-snell/internal/reuse"
	"github.com/sagernet/sing/common/buf"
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

// Closing the logical connection must release a request read that the client
// never ends, even though the response has already been completed.
func TestServerReuseCloseInterruptsBlockedRead(t *testing.T) {
	conn, reader, peer := newNotifyConn(t)
	readDone := make(chan struct{})
	go func() { conn.Read(make([]byte, 1)); close(readDone) }()
	waitNotify(t, reader.entered, "request read")
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := peer.Read(make([]byte, 1)); err == nil {
		t.Fatal("tunnel is still open")
	}
	if !conn.aborted.Load() {
		t.Fatal("tunnel with a pending request read remains reusable")
	}
	reader.result <- net.ErrClosed
	waitNotify(t, readDone, "read completion")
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
