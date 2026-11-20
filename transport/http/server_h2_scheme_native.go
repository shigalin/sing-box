//go:build go1.27 && !http2legacy

package http

import (
	"encoding/binary"
	"net"
	"net/http"
	"reflect"
	"strings"
	"sync"

	"golang.org/x/net/http/httpguts"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// Go 1.27's net/http/internal/http2.newWriterAndRequestNoBody builds URL
// from :path only and always copies the connection's TLS state. Observe
// :scheme on the wire, but leave request parsing/validation and all writes
// to the native server. An unavailable scheme must never imply HTTP.
func preserveHTTP2Scheme(conn net.Conn) (net.Conn, func(*http.Request) string) {
	observer := &h2SchemeConn{
		statedConn: statedConn{Conn: conn, stater: conn.(connectionStater)},
		preface:    len(http2Preface),
		lastStream: h2StreamIDMask,
	}
	observer.decoder = hpack.NewDecoder(4096, observer.headerField) // native server default table size
	// Bound unfinished HPACK literals, even when split across frames.
	observer.decoder.SetMaxStringLength(h2HeaderListSize)
	return observer, observer.scheme
}

const (
	h2StreamIDMask   = 1<<31 - 1
	h2HeaderListSize = maxHeaderBytes + 320 // native HTTP/2 header accounting overhead
)

type h2SchemeConn struct {
	statedConn

	readAccess               sync.Mutex
	preface                  int
	incoming                 h2FrameCursor
	decoder                  *hpack.Decoder
	blockStream, maxStream   uint32
	discardBlock             bool // native rejected HEADERS before starting HPACK
	fragmentFrom, fragmentTo int  // HPACK bytes within the current frame's payload
	block                    h2SchemeBlock

	writeAccess sync.Mutex
	outgoing    h2FrameCursor
	goAwayID    [4]byte

	access     sync.Mutex
	lastStream uint32 // native no longer accepts new requests above this GOAWAY cutoff
	schemes    map[uint32]string
}

// A cursor holds only a partial frame header. It visits payload slices in
// place, including a visit with no payload for a zero-length frame.
type h2FrameCursor struct {
	raw       [9]byte
	headerLen int
	left      int
	header    http2.FrameHeader
}

func (f *h2FrameCursor) observe(p []byte, visit func(http2.FrameHeader, int, []byte)) {
	for len(p) > 0 {
		if f.left == 0 {
			n := copy(f.raw[f.headerLen:], p)
			f.headerLen += n
			p = p[n:]
			if f.headerLen < len(f.raw) {
				return
			}
			f.headerLen = 0
			f.header = http2.FrameHeader{
				Length:   uint32(f.raw[0])<<16 | uint32(f.raw[1])<<8 | uint32(f.raw[2]),
				Type:     http2.FrameType(f.raw[3]),
				Flags:    http2.Flags(f.raw[4]),
				StreamID: binary.BigEndian.Uint32(f.raw[5:]) & h2StreamIDMask,
			}
			f.left = int(f.header.Length)
			if f.left == 0 {
				visit(f.header, 0, nil)
			}
		}
		if n := min(len(p), f.left); n > 0 {
			visit(f.header, int(f.header.Length)-f.left, p[:n])
			f.left -= n
			p = p[n:]
		}
	}
}

func (c *h2SchemeConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.readAccess.Lock()
	defer c.readAccess.Unlock()
	n, err := c.Conn.Read(p)
	skip := min(n, c.preface)
	c.preface -= skip
	if c.decoder != nil {
		c.incoming.observe(p[skip:n], c.readFrame)
	}
	return n, err
}

func (c *h2SchemeConn) readFrame(h http2.FrameHeader, offset int, p []byte) {
	if c.decoder == nil {
		return
	}
	if offset == 0 {
		if c.blockStream != 0 && (h.Type != http2.FrameContinuation || h.StreamID != c.blockStream) {
			c.stopObserving()
			return
		}
		c.fragmentFrom, c.fragmentTo = 0, int(h.Length)
		switch h.Type {
		case http2.FrameHeaders:
			if h.Flags.Has(http2.FlagHeadersPriority) {
				c.fragmentFrom += 5
			}
			if h.Flags.Has(http2.FlagHeadersPadded) {
				c.fragmentFrom++
			}
			if h.StreamID == 0 || c.fragmentFrom > c.fragmentTo {
				c.stopObserving()
				return
			}
			if h.Flags.Has(http2.FlagHeadersPadded) {
				c.fragmentTo -= int(p[0])
			}
			c.blockStream = h.StreamID
			// Native tracks CONTINUATION order even when it rejects HEADERS
			// before decoding HPACK. Consume the framing but not the fields.
			c.discardBlock = c.fragmentTo < c.fragmentFrom
			if !c.discardBlock {
				c.block = h2SchemeBlock{}
				c.decoder.SetEmitEnabled(true)
			}
		case http2.FrameContinuation:
			if c.blockStream == 0 {
				c.stopObserving()
				return
			}
		}
	}

	end := offset + len(p)
	switch h.Type {
	case http2.FrameRSTStream:
		if h.StreamID != 0 && h.Length == 4 && end == 4 {
			c.forget(h.StreamID)
		}
	case http2.FrameGoAway:
		if h.StreamID == 0 && h.Length >= 8 && end == int(h.Length) {
			// Native enters graceful shutdown on receipt of GOAWAY,
			// even if its own GOAWAY is waiting to be written.
			c.limitStreams(c.maxStream)
		}
	case http2.FrameHeaders, http2.FrameContinuation:
		if c.blockStream == 0 {
			return
		}
		endHeaders := end == int(h.Length) && h.Flags.Has(http2.FlagHeadersEndHeaders)
		if c.discardBlock {
			if endHeaders {
				c.blockStream = 0
				c.discardBlock = false
			}
			return
		}
		from, to := max(offset, c.fragmentFrom), min(end, c.fragmentTo)
		for from < to {
			// The decoder can copy the current input when finishing a
			// split literal. Bound that copy independently of frame size.
			next := min(to, from+(16<<10))
			if _, err := c.decoder.Write(p[from-offset : next-offset]); err != nil {
				c.stopObserving()
				return
			}
			from = next
		}
		if endHeaders {
			if c.decoder.Close() != nil {
				c.stopObserving()
				return
			}
			c.record(c.blockStream)
			c.blockStream = 0
		}
	}
}

func (c *h2SchemeConn) stopObserving() {
	// A connection-level framing/compression error is not recoverable.
	// Still pass the original bytes through for native error handling.
	c.decoder = nil
	c.access.Lock()
	clear(c.schemes)
	c.access.Unlock()
}

// Keep the native decoder's emit behavior for blocks it rejects. In
// particular, HPACK still updates its dynamic table with emission disabled,
// but skips decoding non-indexed strings. None of this decides what gets
// delivered to the application; that remains the native server's job.
type h2SchemeBlock struct {
	headers, trailers int
	headerCount       int
	trailerCount      int
	pseudos           uint8
	sawRegular        bool
	invalidPseudo     bool
	invalidField      bool
	truncated         bool
	connect           bool
	scheme            string
}

func (c *h2SchemeConn) headerField(field hpack.HeaderField) {
	b := &c.block
	isPseudo := field.IsPseudo()
	if !httpguts.ValidHeaderFieldValue(field.Value) ||
		(isPseudo && b.sawRegular) || (!isPseudo && !validH2SchemeFieldName(field.Name)) {
		b.invalidField = true
		c.decoder.SetEmitEnabled(false)
		return
	}
	b.sawRegular = b.sawRegular || !isPseudo
	if field.Name == "trailer" {
		count := strings.Count(field.Value, ",") + 1
		b.trailerCount += count
		b.trailers += len(field.Value) - count + 1 + 32*count
	} else {
		b.headerCount++
		b.headers += int(field.Size())
	}
	if b.headers > h2HeaderListSize || b.trailers > h2HeaderListSize ||
		b.headerCount > http.DefaultMaxHeaderValueCount || b.trailerCount > http.DefaultMaxHeaderValueCount {
		b.truncated = true
		c.decoder.SetEmitEnabled(false)
		return
	}
	if !isPseudo {
		return
	}
	var bit uint8
	switch field.Name {
	case ":method":
		bit = 1 << 0
		b.connect = field.Value == http.MethodConnect
	case ":scheme":
		bit = 1 << 1
		switch field.Value {
		case "http":
			b.scheme = "http"
		case "https":
			b.scheme = "https"
		}
	case ":authority":
		bit = 1 << 2
	case ":path":
		bit = 1 << 3
	case ":protocol":
		bit = 1 << 4
	case ":status":
		bit = h2StatusPseudo
	}
	if bit == 0 || b.pseudos&bit != 0 {
		b.invalidPseudo = true
	}
	b.pseudos |= bit
}

func validH2SchemeFieldName(name string) bool {
	for _, r := range name {
		if !httpguts.IsTokenRune(r) || ('A' <= r && r <= 'Z') {
			return false
		}
	}
	return name != ""
}

const h2StatusPseudo = 1 << 5

func (c *h2SchemeConn) record(id uint32) {
	b := &c.block
	if b.invalidField || b.invalidPseudo || (b.pseudos&h2StatusPseudo != 0 && b.pseudos != h2StatusPseudo) {
		return // native resets this stream
	}
	if id <= c.maxStream {
		return // trailers cannot replace the initial scheme
	}
	c.maxStream = id
	if b.truncated || b.connect || b.scheme == "" {
		return
	}
	c.access.Lock()
	defer c.access.Unlock()
	if id <= c.lastStream {
		if c.schemes == nil {
			c.schemes = make(map[uint32]string)
		}
		c.schemes[id] = b.scheme
	}
}

func (c *h2SchemeConn) Write(p []byte) (int, error) {
	c.writeAccess.Lock()
	defer c.writeAccess.Unlock()
	n, err := c.Conn.Write(p)
	c.outgoing.observe(p[:n], c.writeFrame)
	return n, err
}

func (c *h2SchemeConn) writeFrame(h http2.FrameHeader, offset int, p []byte) {
	end := offset + len(p)
	if h.Type == http2.FrameGoAway && h.StreamID == 0 && h.Length >= 8 {
		if offset < len(c.goAwayID) {
			copy(c.goAwayID[offset:], p)
		}
		if end == int(h.Length) {
			c.limitStreams(binary.BigEndian.Uint32(c.goAwayID[:]) & h2StreamIDMask)
		}
	}
	if h.StreamID == 0 || end != int(h.Length) {
		return
	}
	switch h.Type {
	case http2.FrameRSTStream:
		if h.Length == 4 {
			c.forget(h.StreamID)
		}
	case http2.FrameHeaders, http2.FrameData:
		// END_STREAM has the same bit in both frame types. The application
		// consumes the scheme before responding, but native can also send
		// a response directly (e.g. 400), without calling the application.
		if h.Flags.Has(http2.FlagHeadersEndStream) {
			c.forget(h.StreamID)
		}
	}
}

func (c *h2SchemeConn) limitStreams(last uint32) {
	c.access.Lock()
	defer c.access.Unlock()
	if last < c.lastStream {
		c.lastStream = last
		for id := range c.schemes {
			if id > last {
				delete(c.schemes, id)
			}
		}
	}
}

func (c *h2SchemeConn) forget(id uint32) {
	c.access.Lock()
	delete(c.schemes, id)
	c.access.Unlock()
}

func (c *h2SchemeConn) scheme(request *http.Request) string {
	// The public Request has no stream ID. On Go 1.27 the internal request
	// body refers to the stream; read only its immutable ID, without unsafe.
	body := reflect.ValueOf(request.Body)
	if body.Kind() != reflect.Pointer || body.IsNil() {
		return ""
	}
	body = body.Elem()
	if body.Type().PkgPath() != "net/http/internal/http2" || body.Type().Name() != "requestBody" {
		return ""
	}
	stream := body.FieldByName("stream")
	if stream.Kind() != reflect.Pointer || stream.IsNil() || stream.Elem().Kind() != reflect.Struct {
		return ""
	}
	id := stream.Elem().FieldByName("id")
	if id.Kind() != reflect.Uint32 {
		return ""
	}
	streamID := uint32(id.Uint())
	c.access.Lock()
	scheme := c.schemes[streamID]
	delete(c.schemes, streamID)
	c.access.Unlock()
	return scheme
}
