//go:build !go1.27 || http2legacy

package http

import (
	"net"
	"net/http"
)

func preserveHTTP2Scheme(conn net.Conn) (net.Conn, func(*http.Request) string) {
	// On a TLS connection, legacy x/net/http2 sets Request.TLS only
	// for :scheme https (serverConn.newWriterAndRequestNoBody).
	return conn, func(request *http.Request) string {
		if request.TLS != nil {
			return "https"
		}
		return "http"
	}
}
