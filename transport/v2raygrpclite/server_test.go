package v2raygrpclite

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

type stalledResponseWriter struct {
	header   http.Header
	writing  chan struct{}
	unblock  chan struct{}
	onceW    sync.Once
	onceU    sync.Once
	deadline time.Time
}

func newStalledResponseWriter() *stalledResponseWriter {
	return &stalledResponseWriter{
		header:  make(http.Header),
		writing: make(chan struct{}),
		unblock: make(chan struct{}),
	}
}

func (w *stalledResponseWriter) Header() http.Header         { return w.header }
func (w *stalledResponseWriter) WriteHeader(int)             {}
func (w *stalledResponseWriter) Flush()                      {}
func (w *stalledResponseWriter) SetWriteDeadline(t time.Time) error {
	w.deadline = t
	w.onceU.Do(func() { close(w.unblock) })
	return nil
}

func (w *stalledResponseWriter) Write(p []byte) (int, error) {
	w.onceW.Do(func() { close(w.writing) })
	<-w.unblock
	return 0, os.ErrDeadlineExceeded
}

type testServerHandler struct {
	onConn func(net.Conn, N.CloseHandlerFunc)
}

func (h testServerHandler) NewConnectionEx(_ context.Context, conn net.Conn, _ M.Socksaddr, _ M.Socksaddr, onClose N.CloseHandlerFunc) {
	h.onConn(conn, onClose)
}

func TestServerGunConnCloseUnblocksStalledWrite(t *testing.T) {
	rw := newStalledResponseWriter()
	pr, pw := io.Pipe()
	defer pw.Close()

	req := httptest.NewRequest(http.MethodPost, "https://example.com/svc/Tun", pr)
	req.Header.Set("Content-Type", "application/grpc")

	writeDone := make(chan error, 1)
	serveDone := make(chan struct{})
	srv := &Server{
		path: "/svc/Tun",
		handler: testServerHandler{onConn: func(conn net.Conn, onClose N.CloseHandlerFunc) {
			go func() {
				_, err := conn.Write([]byte("payload"))
				writeDone <- err
			}()
			<-rw.writing
			_ = conn.Close()
			onClose(nil)
		}},
	}
	go func() {
		defer close(serveDone)
		srv.ServeHTTP(rw, req)
	}()

	select {
	case <-serveDone:
	case <-time.After(2 * time.Second):
		rw.SetWriteDeadline(time.Now())
		t.Fatal("ServeHTTP / CloseWrapper deadlocked on stalled write")
	}
	require.Error(t, <-writeDone)
}
