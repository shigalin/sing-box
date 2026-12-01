package anytls

import (
	"context"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-anytls"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type blockingWriteConn struct {
	net.Conn
	armBlock  atomic.Bool
	blocked   chan struct{}
	blockOnce sync.Once
	closed    chan struct{}
	closeOnce sync.Once
}

func newBlockingWriteConn(conn net.Conn) *blockingWriteConn {
	return &blockingWriteConn{
		Conn:    conn,
		blocked: make(chan struct{}),
		closed:  make(chan struct{}),
	}
}

func (c *blockingWriteConn) Write(p []byte) (int, error) {
	if c.armBlock.Load() {
		c.blockOnce.Do(func() { close(c.blocked) })
		<-c.closed
		return 0, net.ErrClosed
	}
	return c.Conn.Write(p)
}

func (c *blockingWriteConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

type anytlsTestHandler struct {
	onConn func(conn net.Conn)
}

func (h *anytlsTestHandler) NewConnectionEx(_ context.Context, conn net.Conn, _ M.Socksaddr, _ M.Socksaddr, onClose N.CloseHandlerFunc) {
	h.onConn(conn)
	if onClose != nil {
		onClose(nil)
	}
}

func TestControlFrameWriteLockTimeout(t *testing.T) {
	clientRaw, serverRaw := net.Pipe()
	serverConn := newBlockingWriteConn(serverRaw)
	defer clientRaw.Close()
	defer serverConn.Close()

	streamReady := make(chan net.Conn, 1)
	releaseHandler := make(chan struct{})
	defer close(releaseHandler)

	service, err := anytls.NewMultiService[string](anytls.ServiceOptions{
		Logger: logger.NOP(),
		Handler: &anytlsTestHandler{
			onConn: func(conn net.Conn) {
				streamReady <- conn
				<-releaseHandler
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = service.UpdateUsers([]string{"alice"}, []string{"test-password"}); err != nil {
		t.Fatal(err)
	}

	serviceDone := make(chan error, 1)
	go func() {
		serviceDone <- service.NewConnection(
			context.Background(),
			serverConn,
			M.ParseSocksaddrHostPort("127.0.0.1", 10000),
			nil,
		)
	}()

	var dialOnce sync.Once
	client, err := anytls.NewClient(anytls.ClientOptions{
		Password: "test-password",
		Logger:   logger.NOP(),
		DialOut: func(context.Context) (net.Conn, error) {
			var conn net.Conn
			dialOnce.Do(func() { conn = clientRaw })
			if conn == nil {
				return nil, net.ErrClosed
			}
			return conn, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	clientStream, err := client.DialContext(ctx, M.ParseSocksaddrHostPort("example.com", 80))
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	defer clientStream.Close()

	if _, err = clientStream.Write([]byte("ping")); err != nil {
		t.Fatalf("client write: %v", err)
	}

	var serverStream net.Conn
	select {
	case serverStream = <-streamReady:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for server stream")
	}

	if err = N.ReportConnHandshakeSuccess(serverStream, serverStream); err != nil {
		t.Fatalf("ReportConnHandshakeSuccess: %v", err)
	}
	buf := make([]byte, 4)
	if _, err = io.ReadFull(serverStream, buf); err != nil {
		t.Fatalf("server read: %v", err)
	}

	// Stall the next transport write so a data write holds the session write lock.
	serverConn.armBlock.Store(true)
	writeDone := make(chan error, 1)
	go func() {
		_, err := serverStream.Write([]byte("stalled-data"))
		writeDone <- err
	}()
	select {
	case <-serverConn.blocked:
	case err := <-writeDone:
		t.Fatalf("server write returned before blocking: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for server write to hold the session write lock")
	}

	// Closing the stream sends a FIN control frame. Waiting for the session
	// write lock must time out and tear down the stalled session rather than
	// blocking indefinitely.
	closeDone := make(chan error, 1)
	go func() {
		closeDone <- serverStream.Close()
	}()

	select {
	case <-closeDone:
	case <-time.After(7 * time.Second):
		_ = serverConn.Close()
		<-closeDone
		t.Fatal("serverStream.Close blocked past controlFrameWriteTimeout waiting for the session write lock")
	}

	select {
	case <-writeDone:
	case <-time.After(2 * time.Second):
		t.Fatal("stalled server write did not unblock after control-frame write-lock timeout")
	}

	select {
	case <-serviceDone:
	case <-time.After(2 * time.Second):
		t.Fatal("server session did not exit after control-frame write-lock timeout")
	}
}
