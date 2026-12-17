package http

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"reflect"
	"sync"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// net/http builds Request.URL from :path. Request.TLS can describe the proxy
// connection, not the target. Observe :scheme before ServeConn discards it,
// without changing the client's header budget or the boundaries of its frames.
type http2ProxyConn struct {
	net.Conn

	// Owned by the HTTP/2 reader. Decode all header blocks, including
	// CONNECT and trailers, to keep the HPACK dynamic table synchronized.
	framer    *http2.Framer
	decoder   *hpack.Decoder
	pending   bytes.Buffer
	remaining int
	lastID    uint32
	decoding  bool
	forward   bool
	scheme    string

	// Owned by the HTTP/2 writer.
	writeHeader    [9]byte
	writeOffset    int
	writeRemaining int

	access   sync.Mutex
	draining bool
	schemes  map[uint32]string
}

func newHTTP2ProxyConn(conn net.Conn) *http2ProxyConn {
	c := &http2ProxyConn{
		Conn:      conn,
		remaining: len(http2.ClientPreface),
		schemes:   make(map[uint32]string),
	}
	c.framer = http2.NewFramer(nil, io.TeeReader(conn, &c.pending))
	c.framer.SetMaxReadFrameSize(1 << 20)
	c.decoder = hpack.NewDecoder(4096, func(field hpack.HeaderField) {
		switch field.Name {
		case ":method":
			c.forward = field.Value != http.MethodConnect
		case ":scheme":
			c.scheme = field.Value
		}
		if !field.IsPseudo() || c.forward && c.scheme != "" {
			c.decoder.SetEmitEnabled(false)
		}
	})
	// Match Go's conversion from MaxHeaderBytes to HTTP/2 header list size.
	c.decoder.SetMaxStringLength(maxHeaderBytes + 10*32)
	return c
}

func (c *http2ProxyConn) Read(p []byte) (int, error) {
	if c.pending.Len() > 0 {
		return c.pending.Read(p)
	}
	if c.remaining > 0 {
		n, err := c.Conn.Read(p[:min(len(p), c.remaining)])
		c.remaining -= n
		return n, err
	}
	header, err := c.framer.ReadFrameHeader()
	if err != nil {
		return 0, err
	}
	// After a stream error on HEADERS, ServeConn ignores the remaining
	// CONTINUATION frames. They must not update our HPACK table either.
	headerBlock := header.Type == http2.FrameHeaders || header.Type == http2.FrameContinuation && c.decoding
	if !headerBlock {
		switch header.Type {
		case http2.FrameRSTStream:
			c.takeScheme(header.StreamID)
		case http2.FrameGoAway:
			c.startDraining()
		}
		c.remaining = int(header.Length)
		return c.pending.Read(p)
	}
	frame, err := c.framer.ReadFrameForHeader(header)
	if err != nil {
		// A stream error (e.g. invalid padding) belongs to ServeConn.
		// Returning it as a socket error would also close unrelated streams.
		if _, ok := err.(http2.StreamError); ok {
			return c.pending.Read(p)
		}
		return 0, err
	}
	fragment := frame.(interface{ HeaderBlockFragment() []byte }).HeaderBlockFragment()
	_, err = c.decoder.Write(fragment)
	if err != nil {
		return 0, err
	}
	c.decoding = !header.Flags.Has(http2.FlagHeadersEndHeaders)
	if c.decoding {
		return c.pending.Read(p)
	}
	err = c.decoder.Close()
	if err != nil {
		return 0, err
	}
	// Client stream IDs increase. Trailers cannot replace a scheme,
	// even when the handler for the initial HEADERS hasn't run yet.
	if header.StreamID > c.lastID {
		c.lastID = header.StreamID
		if c.forward && (c.scheme == "http" || c.scheme == "https") {
			c.access.Lock()
			if !c.draining {
				c.schemes[header.StreamID] = c.scheme
			}
			c.access.Unlock()
		}
	}
	c.forward, c.scheme = false, ""
	c.decoder.SetEmitEnabled(true)
	return c.pending.Read(p)
}

// ServeConn may reject a request (e.g. 431 or RST_STREAM) without calling
// ServeHTTP. Retire those entries too. Writes can split or batch frames.
func (c *http2ProxyConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	for data := p[:n]; len(data) > 0; {
		if c.writeRemaining > 0 {
			skip := min(c.writeRemaining, len(data))
			c.writeRemaining -= skip
			data = data[skip:]
			continue
		}
		count := copy(c.writeHeader[c.writeOffset:], data)
		c.writeOffset += count
		data = data[count:]
		if c.writeOffset == len(c.writeHeader) {
			header := c.writeHeader[:]
			c.writeOffset = 0
			c.writeRemaining = int(binary.BigEndian.Uint32(header[:4]) >> 8)
			switch http2.FrameType(header[3]) {
			case http2.FrameHeaders, http2.FrameRSTStream:
				c.takeScheme(binary.BigEndian.Uint32(header[5:]) & 0x7fffffff)
			case http2.FrameGoAway:
				c.startDraining()
			}
		}
	}
	return n, err
}

// Go can silently discard new streams after GOAWAY. Keep only entries
// already published for handlers that may still be waiting to run.
func (c *http2ProxyConn) startDraining() {
	c.access.Lock()
	c.draining = true
	c.access.Unlock()
}

func (c *http2ProxyConn) takeScheme(id uint32) string {
	c.access.Lock()
	defer c.access.Unlock()
	scheme := c.schemes[id]
	delete(c.schemes, id)
	return scheme
}

// Both net/http and x/net/http2 keep the immutable stream ID in requestBody.
// Neither exposes it on Request. Reject forwarding if the layout changes.
// A client-supplied header cannot establish the scheme.
func (c *http2ProxyConn) requestScheme(body io.ReadCloser) string {
	if c == nil {
		return ""
	}
	value := reflect.ValueOf(body)
	for _, field := range []string{"stream", "id"} {
		if value.Kind() != reflect.Pointer || value.IsNil() || value.Elem().Kind() != reflect.Struct {
			return ""
		}
		value = value.Elem().FieldByName(field)
	}
	if value.Kind() != reflect.Uint32 {
		return ""
	}
	return c.takeScheme(uint32(value.Uint()))
}
