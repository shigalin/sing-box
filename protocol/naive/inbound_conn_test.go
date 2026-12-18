package naive

import (
	"io"
	"net/http"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/transport/v2rayhttp"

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

	wrapper := v2rayhttp.NewHTTP2Wrapper(&naiveH2Conn{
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
