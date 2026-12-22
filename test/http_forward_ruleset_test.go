package main

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/stretchr/testify/require"
)

func TestHTTPForwardRuleSetReload(t *testing.T) {
	for _, kind := range []string{C.RuleSetTypeLocal, C.RuleSetTypeRemote} {
		t.Run(kind, func(t *testing.T) {
			finishFirst := make(chan struct{})
			first := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				writer.Header().Set("Content-Length", "5")
				writer.WriteHeader(http.StatusOK)
				writer.(http.Flusher).Flush()
				select {
				case <-finishFirst:
					io.WriteString(writer, "first")
				case <-request.Context().Done():
				}
			}))
			t.Cleanup(first.Close)
			second := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				io.WriteString(writer, "second")
			}))
			t.Cleanup(second.Close)
			firstPort := first.Listener.Addr().(*net.TCPAddr).Port
			secondPort := second.Listener.Addr().(*net.TCPAddr).Port
			content := func(port int) string {
				return fmt.Sprintf(`{"version": 1, "rules": [{"port": %d}]}`, port)
			}

			setOptions := option.RuleSet{Type: kind, Tag: []string{"local-origins"}, Format: C.RuleSetFormatSource}
			var reload func()
			switch kind {
			case C.RuleSetTypeLocal:
				path := filepath.Join(t.TempDir(), "origins.json")
				require.NoError(t, os.WriteFile(path, []byte(content(secondPort)), 0o600))
				setOptions.LocalOptions = option.LocalRuleSet{Path: path}
				reload = func() {
					require.NoError(t, os.WriteFile(path, []byte(content(firstPort)), 0o600))
				}
			case C.RuleSetTypeRemote:
				var updated atomic.Bool
				server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
					etag, port := `"before"`, secondPort
					if updated.Load() {
						etag, port = `"after"`, firstPort
					}
					writer.Header().Set("ETag", etag)
					if request.Header.Get("If-None-Match") == etag {
						writer.WriteHeader(http.StatusNotModified)
						return
					}
					io.WriteString(writer, content(port))
				}))
				t.Cleanup(server.Close)
				setOptions.RemoteOptions = option.RemoteRuleSet{
					URL:            server.URL,
					UpdateInterval: badoption.Duration(100 * time.Millisecond),
				}
				reload = func() { updated.Store(true) }
			}

			// Start with only a DNS rule referencing the set so UpdateRules will keep
			// it, and we can stall its reload notification before installing the route rule.
			instance := startInstance(t, option.Options{
				DNS: dnsRuleSetOptions("local-origins"),
				Inbounds: []option.Inbound{{
					Type: C.TypeHTTP,
					Options: &option.HTTPInboundOptions{
						ListenOptions: option.ListenOptions{Listen: common.Ptr(badoption.Addr(localIP)), ListenPort: serverPort},
						Version:       []int{1},
					},
				}},
				Outbounds: []option.Outbound{{Type: C.TypeDirect, Tag: "direct"}},
				Route:     &option.RouteOptions{RuleSet: []option.RuleSet{setOptions}},
			})
			router := instance.Router()
			set := routerRuleSet(t, router, "local-origins")
			published := make(chan struct{}, 1)
			resumeCallbacks := make(chan struct{})
			callback := set.RegisterCallback(func(adapter.RuleSet) {
				select {
				case published <- struct{}{}:
				default:
				}
				<-resumeCallbacks
			})
			defer set.UnregisterCallback(callback)
			defer close(resumeCallbacks)
			require.NoError(t, router.UpdateRules([]option.Rule{{
				Type: C.RuleTypeDefault,
				DefaultOptions: option.DefaultRule{
					RawDefaultRule: option.RawDefaultRule{RuleSet: []string{"local-origins"}},
					RuleAction: option.RuleAction{
						Action: C.RuleActionTypeRoute,
						RouteOptions: option.RouteActionOptions{
							Outbound:                     option.OutboundReference{Tag: "direct"},
							RawRouteOptionsActionOptions: option.RawRouteOptionsActionOptions{OverridePort: uint16(firstPort)},
						},
					},
				},
			}}, []option.RuleSet{setOptions}))
			require.Same(t, set, routerRuleSet(t, router, "local-origins"))

			conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", serverPort), 5*time.Second)
			require.NoError(t, err)
			defer conn.Close()
			require.NoError(t, conn.SetDeadline(time.Now().Add(10*time.Second)))
			reader := bufio.NewReader(conn)
			forward := func() *http.Response {
				t.Helper()
				request, err := http.NewRequest(http.MethodGet, second.URL, nil)
				require.NoError(t, err)
				require.NoError(t, request.WriteProxy(conn))
				response, err := http.ReadResponse(reader, request)
				require.NoError(t, err)
				require.Equal(t, http.StatusOK, response.StatusCode)
				require.False(t, response.Close)
				return response
			}
			readBody := func(response *http.Response) string {
				t.Helper()
				defer response.Body.Close()
				body, err := io.ReadAll(response.Body)
				require.NoError(t, err)
				return string(body)
			}

			matchesTarget := func() bool {
				return set.Match(&adapter.InboundContext{Destination: M.ParseSocksaddr(second.Listener.Addr().String())})
			}
			require.True(t, matchesTarget())
			response := forward()
			reload()
			select {
			case <-published:
			case <-time.After(5 * time.Second):
				t.Fatal("rule-set was not reloaded")
			}
			require.False(t, matchesTarget())
			close(finishFirst)
			require.Equal(t, "first", readBody(response))
			// The next request has the same target and client connection, but must
			// route again even though reload notification is still stalled.
			require.Equal(t, "second", readBody(forward()))
		})
	}
}
