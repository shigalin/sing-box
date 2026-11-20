package http

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/sagernet/sing/common/auth"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
)

type nopHandler struct {
	Handler
}

func TestHTTP2HandlerConsumesSchemeOnEarlyReject(t *testing.T) {
	for _, test := range []struct {
		name    string
		handler Handler
		status  int
	}{
		{"no forward handler", nil, http.StatusNotFound},
		{"authentication failure", nopHandler{}, http.StatusProxyAuthRequired},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := NewServer(ServerOptions{
				Authenticator: auth.NewAuthenticator([]auth.User{{Username: "user", Password: "pass"}}),
				Logger:        logger.NOP(),
				HTTP2:         true,
			})
			var taken int
			handler := &httpHandler{
				server:  server,
				handler: test.handler,
				source:  M.ParseSocksaddr("127.0.0.1:1"),
				requestScheme: func(*http.Request) string {
					taken++
					return "http"
				},
			}
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/", nil))
			if recorder.Code != test.status {
				t.Fatalf("status = %d, want %d", recorder.Code, test.status)
			}
			if taken != 1 {
				t.Errorf("schemes taken = %d, want 1", taken)
			}
		})
	}
}
