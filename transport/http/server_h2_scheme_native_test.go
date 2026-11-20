//go:build go1.27 && !http2legacy

package http

import (
	"bytes"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"testing"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

type replayConn struct {
	net.Conn
	reader io.Reader
	writer io.Writer
}

func (c *replayConn) Read(p []byte) (int, error)  { return c.reader.Read(p) }
func (c *replayConn) Write(p []byte) (int, error) { return c.writer.Write(p) }

func (c *replayConn) ConnectionState() tls.ConnectionState { return tls.ConnectionState{} }

type h2ShortWriter struct {
	io.Writer
	limit int
}

func (w h2ShortWriter) Write(p []byte) (int, error) {
	n, err := w.Writer.Write(p[:w.limit])
	if err != nil {
		return n, err
	}
	return n, io.ErrShortWrite
}

type h2WireWriter struct {
	t       *testing.T
	wire    bytes.Buffer
	framer  *http2.Framer
	block   bytes.Buffer
	encoder *hpack.Encoder
}

func newH2WireWriter(t *testing.T) *h2WireWriter {
	w := &h2WireWriter{t: t}
	w.wire.WriteString(http2Preface)
	w.framer = http2.NewFramer(&w.wire, nil)
	w.encoder = hpack.NewEncoder(&w.block)
	if err := w.framer.WriteSettings(); err != nil {
		t.Fatal(err)
	}
	return w
}

func (w *h2WireWriter) encode(fields ...string) []byte {
	w.block.Reset()
	for i := 0; i < len(fields); i += 2 {
		if err := w.encoder.WriteField(hpack.HeaderField{Name: fields[i], Value: fields[i+1]}); err != nil {
			w.t.Fatal(err)
		}
	}
	return bytes.Clone(w.block.Bytes())
}

// headers writes a request header block, split into fragments of at most
// fragment bytes across HEADERS and CONTINUATION frames.
func (w *h2WireWriter) headers(id uint32, fragment int, fields ...string) {
	block := w.encode(fields...)
	first := block[:min(fragment, len(block))]
	block = block[len(first):]
	if err := w.framer.WriteHeaders(http2.HeadersFrameParam{StreamID: id, BlockFragment: first, EndStream: true, EndHeaders: len(block) == 0}); err != nil {
		w.t.Fatal(err)
	}
	for len(block) > 0 {
		next := block[:min(fragment, len(block))]
		block = block[len(next):]
		if err := w.framer.WriteContinuation(id, len(block) == 0, next); err != nil {
			w.t.Fatal(err)
		}
	}
}

// replay reads wire through the scheme observer in small reads and checks
// that the bytes pass through unchanged.
func replay(t *testing.T, wire []byte) *h2SchemeConn {
	t.Helper()
	observed, _ := preserveHTTP2Scheme(&replayConn{reader: bytes.NewReader(wire)})
	conn := observed.(*h2SchemeConn)
	// Stop at the end of the written frames to inspect pending streams.
	var out bytes.Buffer
	buffer := make([]byte, 7)
	for out.Len() < len(wire) {
		n, err := conn.Read(buffer)
		out.Write(buffer[:n])
		if err != nil {
			t.Fatalf("read after %d of %d bytes: %v", out.Len(), len(wire), err)
		}
	}
	if !bytes.Equal(out.Bytes(), wire) {
		t.Fatalf("replayed %d bytes, want the original %d bytes unchanged", out.Len(), len(wire))
	}
	return conn
}

func request(scheme string) []string {
	return []string{":method", "GET", ":scheme", scheme, ":authority", "example.test", ":path", "/"}
}

func TestH2SchemeDoesNotReadAhead(t *testing.T) {
	w := newH2WireWriter(t)
	w.headers(1, 2, request("http")...)
	wire := w.wire.Bytes()
	reader := bytes.NewReader(wire)
	conn, _ := preserveHTTP2Scheme(&replayConn{reader: reader})
	for i, want := range wire {
		var one [1]byte
		if _, err := io.ReadFull(conn, one[:]); err != nil || one[0] != want {
			t.Fatalf("read byte %d = %x, %v; want %x", i, one[0], err, want)
		}
		if consumed := len(wire) - reader.Len(); consumed != i+1 {
			t.Fatalf("returning byte %d consumed %d wire bytes, want %d", i, consumed, i+1)
		}
	}
}

func TestH2SchemeContinuationFramingDoesNotExhaustObservation(t *testing.T) {
	w := newH2WireWriter(t)
	block := w.encode(request("http")...)
	start := w.wire.Len()
	if err := w.framer.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, EndStream: true}); err != nil {
		t.Fatal(err)
	}
	// Empty fragments add wire framing, not header-list bytes.
	for w.wire.Len()-start <= 5*maxHeaderBytes {
		if err := w.framer.WriteContinuation(1, false, nil); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.framer.WriteContinuation(1, true, block); err != nil {
		t.Fatal(err)
	}
	w.headers(3, 1<<14, request("https")...)
	conn := replay(t, w.wire.Bytes())
	if conn.schemes[1] != "http" || conn.schemes[3] != "https" {
		t.Fatalf("schemes = %v, want both streams", conn.schemes)
	}
}

func TestH2SchemeKeepsPendingStreams(t *testing.T) {
	w := newH2WireWriter(t)
	const streams = 1100
	for i := range streams {
		w.headers(uint32(2*i+1), 1<<14, request("http")...)
	}
	conn := replay(t, w.wire.Bytes())
	for i := range streams {
		id := uint32(2*i + 1)
		if conn.schemes[id] != "http" {
			t.Fatalf("pending stream %d lost its scheme", id)
		}
	}
}

func TestH2SchemeReplayAndContinuation(t *testing.T) {
	w := newH2WireWriter(t)
	block := w.encode(request("http")...)
	if err := w.framer.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: block, EndHeaders: true}); err != nil {
		t.Fatal(err)
	}
	if err := w.framer.WriteData(1, true, []byte("body")); err != nil {
		t.Fatal(err)
	}
	block = w.encode(append(request("https"), "x-padding", "continuation")...)
	if err := w.framer.WriteHeaders(http2.HeadersFrameParam{
		StreamID: 3, BlockFragment: block[:3], PadLength: 14,
		Priority: http2.PriorityParam{StreamDep: 1, Weight: 16}, EndStream: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := w.framer.WriteContinuation(3, true, block[3:]); err != nil {
		t.Fatal(err)
	}
	// An invalid field name is a stream error: native resets only stream 5.
	w.headers(5, 1<<14, append(request("http"), "Invalid", "field")...)
	w.headers(7, 1<<14, request("http")...)
	w.headers(9, 1<<14, ":method", "CONNECT", ":authority", "example.test:443")
	w.headers(11, 1<<14, request("ftp")...)
	conn := replay(t, w.wire.Bytes())

	want := map[uint32]string{1: "http", 3: "https", 7: "http"}
	if len(conn.schemes) != len(want) {
		t.Errorf("schemes = %v, want %v", conn.schemes, want)
	}
	for id, scheme := range want {
		if conn.schemes[id] != scheme {
			t.Errorf("stream %d scheme = %q, want %q", id, conn.schemes[id], scheme)
		}
	}
	if conn.maxStream != 11 {
		t.Errorf("maxStream = %d, want 11", conn.maxStream)
	}
}

func TestH2SchemeRetiresClosedStreams(t *testing.T) {
	w := newH2WireWriter(t)
	for _, id := range []uint32{1, 3, 5, 7} {
		w.headers(id, 1<<14, request("http")...)
	}
	if err := w.framer.WriteRSTStream(3, http2.ErrCodeCancel); err != nil {
		t.Fatal(err)
	}
	conn := replay(t, w.wire.Bytes())
	if _, ok := conn.schemes[3]; ok {
		t.Fatal("peer reset left a pending scheme")
	}

	var wire, forwarded bytes.Buffer
	writer := http2.NewFramer(&wire, nil)
	if err := writer.WriteSettingsAck(); err != nil {
		t.Fatal(err)
	}
	if err := writer.WriteRSTStream(5, http2.ErrCodeRefusedStream); err != nil {
		t.Fatal(err)
	}
	partial := wire.Len() - 1 // all but the last reset payload byte
	// A direct native response (such as a 400) may bypass the handler.
	block := w.encode(":status", "400")
	if err := writer.WriteHeaders(http2.HeadersFrameParam{StreamID: 7, BlockFragment: block, EndHeaders: true}); err != nil {
		t.Fatal(err)
	}
	if err := writer.WriteData(7, true, []byte("bad request")); err != nil {
		t.Fatal(err)
	}
	replay := conn.Conn.(*replayConn)
	replay.writer = h2ShortWriter{Writer: &forwarded, limit: partial}
	if n, err := conn.Write(wire.Bytes()); n != partial || err != io.ErrShortWrite {
		t.Fatalf("short write = %d, %v; want %d, %v", n, err, partial, io.ErrShortWrite)
	}
	if conn.schemes[5] != "http" || conn.schemes[7] != "http" {
		t.Fatal("incomplete write retired a pending scheme")
	}
	replay.writer = &forwarded
	// Split frame headers and payloads across writes, and coalesce parts
	// of adjacent frames. Only terminal frames retire an observation.
	for p := wire.Bytes()[partial:]; len(p) > 0; {
		chunk := p[:min(len(p), 7)]
		if n, err := conn.Write(chunk); n != len(chunk) || err != nil {
			t.Fatalf("write = %d, %v; want %d bytes", n, err, len(chunk))
		}
		p = p[len(chunk):]
	}
	if !bytes.Equal(forwarded.Bytes(), wire.Bytes()) {
		t.Fatal("outbound bytes were changed")
	}
	if len(conn.schemes) != 1 || conn.schemes[1] != "http" {
		t.Fatalf("schemes = %v, want only live stream 1", conn.schemes)
	}
}

func TestH2SchemeGoAwayKeepsOnlyAcceptedStreams(t *testing.T) {
	w := newH2WireWriter(t)
	w.headers(1, 1<<14, request("http")...)
	w.headers(3, 1<<14, request("https")...)
	before := w.wire.Len()
	w.headers(5, 1<<14, request("http")...)
	wire := w.wire.Bytes()
	reader := bytes.NewReader(wire)
	var forwarded bytes.Buffer
	observed, _ := preserveHTTP2Scheme(&replayConn{reader: reader, writer: &forwarded})
	conn := observed.(*h2SchemeConn)
	if _, err := io.CopyN(io.Discard, conn, int64(before)); err != nil {
		t.Fatal(err)
	}
	var goAway bytes.Buffer
	if err := http2.NewFramer(&goAway, nil).WriteGoAway(1, http2.ErrCodeNo, nil); err != nil {
		t.Fatal(err)
	}
	for _, b := range goAway.Bytes() {
		if _, err := conn.Write([]byte{b}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := io.Copy(io.Discard, conn); err != nil {
		t.Fatal(err)
	}
	if len(conn.schemes) != 1 || conn.schemes[1] != "http" {
		t.Fatalf("schemes = %v, want only stream 1 after GOAWAY", conn.schemes)
	}
}

func TestH2SchemeKeepsDecodingAfterNativeHeaderRejection(t *testing.T) {
	w := newH2WireWriter(t)
	fields := request("http")
	for range http.DefaultMaxHeaderValueCount {
		fields = append(fields, "x-value", "value")
	}
	// This table entry arrives after native has stopped emitting fields.
	w.headers(1, 1<<14, append(fields, "x-next", "dynamic table entry")...)
	w.headers(3, 1<<14, append(request("https"), "x-next", "dynamic table entry")...)
	conn := replay(t, w.wire.Bytes())
	if len(conn.schemes) != 1 || conn.schemes[3] != "https" {
		t.Fatalf("schemes = %v, want only accepted stream 3", conn.schemes)
	}
}

func TestH2SchemeDiscardedBlockPreservesSubsequentScheme(t *testing.T) {
	w := newH2WireWriter(t)
	w.headers(1, 1<<14, request("http")...)
	conn := replay(t, w.wire.Bytes())

	// At the observer state boundary, a rejected header block still owns
	// the continuation sequence but has not started HPACK decoding.
	conn.blockStream = 3
	conn.discardBlock = true
	conn.readFrame(http2.FrameHeader{Type: http2.FrameContinuation, StreamID: 3}, 0, nil)
	if conn.blockStream != 3 {
		t.Fatal("discard ended before END_HEADERS")
	}
	conn.readFrame(http2.FrameHeader{
		Type: http2.FrameContinuation, StreamID: 3, Flags: http2.FlagContinuationEndHeaders,
	}, 0, nil)
	if conn.blockStream != 0 || conn.discardBlock {
		t.Fatal("discard did not end at END_HEADERS")
	}

	block := w.encode(request("https")...)
	conn.readFrame(http2.FrameHeader{
		Length: uint32(len(block)), Type: http2.FrameHeaders, StreamID: 5, Flags: http2.FlagHeadersEndHeaders,
	}, 0, block)
	if len(conn.schemes) != 2 || conn.schemes[1] != "http" || conn.schemes[5] != "https" {
		t.Fatalf("schemes = %v, want the streams before and after the discard", conn.schemes)
	}
}

func TestH2SchemeConnectionErrorFailsClosed(t *testing.T) {
	w := newH2WireWriter(t)
	w.headers(1, 1<<14, request("http")...)
	// A header block that is not valid HPACK is a connection error.
	if err := w.framer.WriteHeaders(http2.HeadersFrameParam{StreamID: 3, BlockFragment: []byte{0xff, 0xff, 0xff, 0xff}, EndHeaders: true}); err != nil {
		t.Fatal(err)
	}
	w.headers(5, 1<<14, request("http")...)
	conn := replay(t, w.wire.Bytes())

	if len(conn.schemes) != 0 {
		t.Errorf("schemes = %v, want none after a connection error", conn.schemes)
	}
}
