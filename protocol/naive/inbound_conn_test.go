package naive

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

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/transport/v2rayhttp"
	"github.com/sagernet/sing/common/auth"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

type stalledNaiveResponseWriter struct {
	header  http.Header
	writing chan struct{}
	unblock chan struct{}
	onceW   sync.Once
	onceU   sync.Once
}

func newStalledNaiveResponseWriter() *stalledNaiveResponseWriter {
	return &stalledNaiveResponseWriter{
		header:  make(http.Header),
		writing: make(chan struct{}),
		unblock: make(chan struct{}),
	}
}

func (w *stalledNaiveResponseWriter) Header() http.Header { return w.header }
func (w *stalledNaiveResponseWriter) WriteHeader(int)     {}
func (w *stalledNaiveResponseWriter) Flush()              {}
func (w *stalledNaiveResponseWriter) SetWriteDeadline(t time.Time) error {
	w.onceU.Do(func() { close(w.unblock) })
	return nil
}

func (w *stalledNaiveResponseWriter) Write(p []byte) (int, error) {
	w.onceW.Do(func() { close(w.writing) })
	<-w.unblock
	return 0, os.ErrDeadlineExceeded
}

func TestNaiveH2ConnCloseUnblocksStalledWrite(t *testing.T) {
	rw := newStalledNaiveResponseWriter()
	pr, pw := io.Pipe()
	defer pw.Close()

	wrapper := v2rayhttp.NewHTTP2Wrapper(t.Context(), &naiveH2Conn{
		reader:     pr,
		writer:     rw,
		flusher:    rw,
		controller: http.NewResponseController(rw),
	})
	writeDone := make(chan error, 1)
	go func() {
		_, err := wrapper.Write([]byte("payload"))
		writeDone <- err
	}()
	<-rw.writing

	closeDone := make(chan struct{})
	go func() {
		defer close(closeDone)
		wrapper.CloseWrapper()
	}()

	select {
	case <-closeDone:
	case <-time.After(2 * time.Second):
		rw.SetWriteDeadline(time.Now())
		t.Fatal("CloseWrapper deadlocked on stalled naive H2 write")
	}
	require.Error(t, <-writeDone)
}

type authRouter struct {
	adapter.Router
	grant *int
	got   *int
}

type grantKey struct{}

func (r *authRouter) HTTPUserContext(ctx context.Context, user string) context.Context {
	return context.WithValue(ctx, grantKey{}, r.grant)
}

func (r *authRouter) HTTPConnectionRouter(log.ContextLogger) adapter.ConnectionRouterEx {
	return r
}

func (r *authRouter) RouteConnectionEx(ctx context.Context, c net.Conn, meta adapter.InboundContext, done N.CloseHandlerFunc) {
	r.got, _ = ctx.Value(grantKey{}).(*int)
	c.Close()
	done(nil)
}

type onFlush struct {
	*httptest.ResponseRecorder
	change func()
}

func (w onFlush) Flush() { w.ResponseRecorder.Flush(); w.change() }

func TestNaiveKeepsAuthenticationAcrossFlush(t *testing.T) {
	first, second := 1, 2
	r := &authRouter{grant: &first}
	opts := option.NaiveInboundOptions{Network: "tcp", Users: []auth.User{{Username: "42", Password: "test"}}}
	in, err := NewInbound(t.Context(), r, log.NewNOPFactory().Logger(), "naive", opts)
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodConnect, "example.com:443", nil)
	req.Header.Set("Padding", "test")
	req.SetBasicAuth("42", "test")
	req.Header.Set("Proxy-Authorization", req.Header.Get("Authorization"))
	w := onFlush{httptest.NewRecorder(), func() { r.grant = &second }}
	in.(*Inbound).ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code)
	require.Same(t, &first, r.got)
}
