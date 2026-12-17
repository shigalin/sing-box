//go:build go1.27 && !http2legacy

package main

import (
	std_bufio "bufio"
	"io"
	"net"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
)

// Only the native Go 1.27 server enforces MaxHeaderValueCount.
func TestHTTPForwardHTTP2HeaderCount(t *testing.T) {
	for _, mode := range []string{"h2", "h2c"} {
		t.Run(mode, func(t *testing.T) {
			var cc *http2.ClientConn
			if mode == "h2" {
				_, cert, key := createSelfSignedCertificate(t, "example.org")
				startTLSHTTPInbound(t, cert, key, []int{2}, nil)
				cc = dialHTTP2Proxy(t, serverPort)
			} else {
				startCleartextHTTP2Inbound(t)
				conn, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(int(serverPort)), 5*time.Second)
				require.NoError(t, err)
				defer conn.Close()
				cc, err = (&http2.Transport{AllowHTTP: true}).NewClientConn(conn)
				require.NoError(t, err)
				defer cc.Close()
			}
			timer := time.AfterFunc(10*time.Second, func() { cc.Close() })
			defer timer.Stop()
			origin := newForwardOrigin(t)
			check := func(count, status int) {
				t.Helper()
				req := newHTTP2ForwardRequest(t, origin)
				// Four pseudo-headers and two explicit headers.
				for i := 6; i < count; i++ {
					req.Header.Add("X-Test", "a")
				}
				res, err := cc.RoundTrip(req)
				require.NoError(t, err)
				defer res.Body.Close()
				require.Equal(t, status, res.StatusCode)
				_, err = io.Copy(io.Discard, res.Body)
				require.NoError(t, err)
			}
			tunnel := openHTTP2Tunnel(t, cc, origin.host(), proxyAuthorization)
			defer tunnel.close()
			require.Equal(t, http.StatusOK, tunnel.response.StatusCode)
			check(http.DefaultMaxHeaderValueCount, http.StatusOK)
			check(http.DefaultMaxHeaderValueCount+1, http.StatusRequestHeaderFieldsTooLarge)

			// The rejected stream must not close an existing CONNECT tunnel.
			_, err := io.WriteString(tunnel.writer, "GET /hello HTTP/1.1\r\nHost: "+origin.host()+"\r\n\r\n")
			require.NoError(t, err)
			resp, err := http.ReadResponse(std_bufio.NewReader(tunnel.response.Body), nil)
			require.NoError(t, err)
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			require.NoError(t, err)
			require.Equal(t, "hello", string(body))
			check(6, http.StatusOK)
		})
	}
}
