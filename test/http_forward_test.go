package main

import (
	std_bufio "bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/netip"
	"net/textproto"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/experimental/clashmode"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/auth"
	"github.com/sagernet/sing/common/json/badoption"
	"github.com/sagernet/sing/service"

	"github.com/coder/websocket"
	"github.com/stretchr/testify/require"
)

type forwardOrigin struct {
	*httptest.Server
	connections atomic.Int32
}

func newForwardOrigin(t *testing.T) *forwardOrigin {
	origin := &forwardOrigin{}
	mux := http.NewServeMux()
	mux.HandleFunc("/hello", func(writer http.ResponseWriter, request *http.Request) {
		if request.Header.Get("Proxy-Authorization") != "" || request.Header.Get("Proxy-Connection") != "" {
			writer.WriteHeader(http.StatusBadRequest)
			return
		}
		if _, loaded := request.Header["User-Agent"]; loaded {
			writer.WriteHeader(http.StatusBadRequest)
			return
		}
		writer.Header().Set("X-Host", request.Host)
		writer.Write([]byte("hello"))
	})
	mux.HandleFunc("/echo", func(writer http.ResponseWriter, request *http.Request) {
		body, err := io.ReadAll(request.Body)
		if err != nil {
			writer.WriteHeader(http.StatusBadRequest)
			return
		}
		writer.Write(body)
	})
	mux.HandleFunc("/chunked", func(writer http.ResponseWriter, request *http.Request) {
		flusher := writer.(http.Flusher)
		for i := 0; i < 3; i++ {
			writer.Write([]byte("chunk"))
			flusher.Flush()
		}
	})
	mux.HandleFunc("/trailer", func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Trailer", "X-Checksum")
		writer.Write([]byte("hello"))
		writer.Header().Set("X-Checksum", "5d41402a")
	})
	mux.HandleFunc("/stream", func(writer http.ResponseWriter, request *http.Request) {
		writer.WriteHeader(http.StatusOK)
		writer.(http.Flusher).Flush()
		time.Sleep(2 * time.Second)
		writer.Write([]byte("late"))
	})
	mux.HandleFunc("/hints", func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Link", "</style.css>; rel=preload")
		writer.WriteHeader(http.StatusEarlyHints)
		writer.Write([]byte("body"))
	})
	mux.HandleFunc("/ws", func(writer http.ResponseWriter, request *http.Request) {
		conn, err := websocket.Accept(writer, request, nil)
		if err != nil {
			return
		}
		defer conn.CloseNow()
		messageType, message, err := conn.Read(request.Context())
		if err != nil {
			return
		}
		conn.Write(request.Context(), messageType, message)
		conn.Close(websocket.StatusNormalClosure, "")
	})
	origin.Server = httptest.NewUnstartedServer(mux)
	origin.Config.ConnState = func(conn net.Conn, state http.ConnState) {
		if state == http.StateNew {
			origin.connections.Add(1)
		}
	}
	origin.Start()
	t.Cleanup(origin.Close)
	return origin
}

func (o *forwardOrigin) url(path string) string {
	return o.URL + path
}

func (o *forwardOrigin) host() string {
	return strings.TrimPrefix(o.URL, "http://")
}

func startForwardProxy(t *testing.T) {
	startInstance(t, option.Options{
		Inbounds: []option.Inbound{
			{
				Type: C.TypeMixed,
				Options: &option.HTTPMixedInboundOptions{
					ListenOptions: option.ListenOptions{
						Listen:     common.Ptr(badoption.Addr(netip.IPv4Unspecified())),
						ListenPort: clientPort,
					},
				},
			},
			{
				Type: C.TypeHTTP,
				Options: &option.HTTPInboundOptions{
					ListenOptions: option.ListenOptions{
						Listen:     common.Ptr(badoption.Addr(netip.IPv4Unspecified())),
						ListenPort: serverPort,
					},
					Users: []auth.User{{Username: "sekai", Password: "password"}},
				},
			},
		},
		Outbounds: []option.Outbound{
			{
				Type: C.TypeDirect,
			},
		},
	})
}

func proxyClient(t *testing.T, port uint16) *http.Client {
	proxyURL, err := url.Parse("http://127.0.0.1:" + strconv.Itoa(int(port)))
	require.NoError(t, err)
	client := &http.Client{
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
		Timeout: 10 * time.Second,
	}
	t.Cleanup(client.CloseIdleConnections)
	return client
}

func TestHTTPForwardKeepAlive(t *testing.T) {
	startForwardProxy(t)
	origin := newForwardOrigin(t)
	client := proxyClient(t, clientPort)
	for i := 0; i < 3; i++ {
		request, err := http.NewRequest(http.MethodGet, origin.url("/hello"), nil)
		require.NoError(t, err)
		request.Header.Set("User-Agent", "")
		response, err := client.Do(request)
		require.NoError(t, err)
		body, err := io.ReadAll(response.Body)
		response.Body.Close()
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, response.StatusCode)
		require.Equal(t, "hello", string(body))
		require.Equal(t, origin.host(), response.Header.Get("X-Host"))
	}
	response, err := client.Post(origin.url("/echo"), "application/octet-stream", strings.NewReader(strings.Repeat("payload", 1024)))
	require.NoError(t, err)
	body, err := io.ReadAll(response.Body)
	response.Body.Close()
	require.NoError(t, err)
	require.Equal(t, strings.Repeat("payload", 1024), string(body))
	request, err := http.NewRequest(http.MethodHead, origin.url("/hello"), nil)
	require.NoError(t, err)
	request.Header.Set("User-Agent", "")
	response, err = client.Do(request)
	require.NoError(t, err)
	response.Body.Close()
	require.Equal(t, http.StatusOK, response.StatusCode)
	require.Equal(t, int64(5), response.ContentLength)
	require.Equal(t, int32(1), origin.connections.Load())
}

func TestHTTPForwardUpdateRules(t *testing.T) {
	testHTTPForwardRouteChange(t, false)
}

func TestHTTPForwardClashMode(t *testing.T) {
	testHTTPForwardRouteChange(t, true)
}

func testHTTPForwardRouteChange(t *testing.T, changeMode bool) {
	t.Helper()
	origin := func(body string) *httptest.Server {
		server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			io.WriteString(writer, body)
		}))
		t.Cleanup(server.Close)
		return server
	}
	first := origin("first")
	second := origin("second")
	rule := func(outbound string, origin *httptest.Server, mode string) option.Rule {
		return option.Rule{
			Type: C.RuleTypeDefault,
			DefaultOptions: option.DefaultRule{
				RawDefaultRule: option.RawDefaultRule{Inbound: []string{"http-in"}, ClashMode: mode},
				RuleAction: option.RuleAction{
					Action: C.RuleActionTypeRoute,
					RouteOptions: option.RouteActionOptions{
						Outbound: option.OutboundReference{Tag: outbound},
						RawRouteOptionsActionOptions: option.RawRouteOptionsActionOptions{
							OverridePort: uint16(origin.Listener.Addr().(*net.TCPAddr).Port),
						},
					},
				},
			},
		}
	}
	options := option.Options{
		Log: &option.LogOptions{Level: "warning"},
		Inbounds: []option.Inbound{{
			Type: C.TypeHTTP,
			Tag:  "http-in",
			Options: &option.HTTPInboundOptions{
				ListenOptions: option.ListenOptions{
					Listen:     common.Ptr(badoption.Addr(localIP)),
					ListenPort: serverPort,
				},
				Version: []int{1},
			},
		}},
		Outbounds: []option.Outbound{
			{Type: C.TypeDirect, Tag: "first"},
			{Type: C.TypeDirect, Tag: "second"},
		},
		Route: &option.RouteOptions{Rules: []option.Rule{rule("first", first, "")}},
	}
	if changeMode {
		options.Route.Rules = []option.Rule{rule("first", first, "Rule"), rule("second", second, "Direct")}
		options.Services = []option.Service{{Type: C.TypeAPI, Options: &option.APIServiceOptions{
			ListenOptions: option.ListenOptions{Listen: common.Ptr(badoption.Addr(localIP))},
		}}}
	}
	ctx := include.Context(t.Context())
	instance, err := box.New(box.Options{Context: ctx, Options: options})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, instance.Close()) })
	require.NoError(t, instance.Start())
	conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(serverPort))), 5*time.Second)
	require.NoError(t, err)
	defer conn.Close()
	require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
	reader := std_bufio.NewReader(conn)
	forward := func(wantBody string) {
		t.Helper()
		request, err := http.NewRequest(http.MethodGet, first.URL, nil)
		require.NoError(t, err)
		require.NoError(t, request.WriteProxy(conn))
		response, err := http.ReadResponse(reader, request)
		require.NoError(t, err)
		defer response.Body.Close()
		require.Equal(t, http.StatusOK, response.StatusCode)
		require.False(t, response.Close)
		body, err := io.ReadAll(response.Body)
		require.NoError(t, err)
		require.Equal(t, wantBody, string(body))
	}
	forward("first")
	if changeMode {
		mode := service.PtrFromContext[clashmode.Manager](ctx)
		require.NotNil(t, mode)
		mode.SetMode("Direct")
		require.Equal(t, "Direct", mode.Mode())
	} else {
		require.NoError(t, instance.Router().UpdateRules([]option.Rule{rule("second", second, "")}, nil))
	}
	forward("second")
}

func TestHTTPForwardChunked(t *testing.T) {
	startForwardProxy(t)
	origin := newForwardOrigin(t)
	client := proxyClient(t, clientPort)
	response, err := client.Get(origin.url("/chunked"))
	require.NoError(t, err)
	body, err := io.ReadAll(response.Body)
	response.Body.Close()
	require.NoError(t, err)
	require.Equal(t, "chunkchunkchunk", string(body))
	require.Equal(t, []string{"chunked"}, response.TransferEncoding)
	response, err = client.Get(origin.url("/hello"))
	require.NoError(t, err)
	response.Body.Close()
	require.Equal(t, int32(1), origin.connections.Load())
}

func TestHTTPForwardEarlyHints(t *testing.T) {
	startForwardProxy(t)
	origin := newForwardOrigin(t)
	client := proxyClient(t, clientPort)
	var hints atomic.Int32
	trace := &httptrace.ClientTrace{
		Got1xxResponse: func(code int, header textproto.MIMEHeader) error {
			if code == http.StatusEarlyHints && header.Get("Link") != "" {
				hints.Add(1)
			}
			return nil
		},
	}
	request, err := http.NewRequestWithContext(httptrace.WithClientTrace(context.Background(), trace), http.MethodGet, origin.url("/hints"), nil)
	require.NoError(t, err)
	response, err := client.Do(request)
	require.NoError(t, err)
	body, err := io.ReadAll(response.Body)
	response.Body.Close()
	require.NoError(t, err)
	require.Equal(t, "body", string(body))
	require.Equal(t, int32(1), hints.Load())

	conn, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(int(serverPort)))
	require.NoError(t, err)
	defer conn.Close()
	_, err = conn.Write([]byte("GET " + origin.url("/hints") + " HTTP/1.1\r\nHost: " + origin.host() + "\r\nProxy-Authorization: " + proxyAuthorization + "\r\n\r\n"))
	require.NoError(t, err)
	reader := std_bufio.NewReader(conn)
	interim, err := http.ReadResponse(reader, nil)
	require.NoError(t, err)
	require.Equal(t, http.StatusEarlyHints, interim.StatusCode)
	require.Empty(t, interim.Header.Values("Content-Length"))
	require.Empty(t, interim.Header.Values("Transfer-Encoding"))
	final, err := http.ReadResponse(reader, nil)
	require.NoError(t, err)
	body, err = io.ReadAll(final.Body)
	require.NoError(t, err)
	require.Equal(t, "body", string(body))
}

func TestHTTPForwardWebSocket(t *testing.T) {
	startForwardProxy(t)
	origin := newForwardOrigin(t)
	client := proxyClient(t, clientPort)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, _, err := websocket.Dial(ctx, "ws://"+origin.host()+"/ws", &websocket.DialOptions{HTTPClient: client})
	require.NoError(t, err)
	defer conn.CloseNow()
	err = conn.Write(ctx, websocket.MessageText, []byte("ping"))
	require.NoError(t, err)
	messageType, message, err := conn.Read(ctx)
	require.NoError(t, err)
	require.Equal(t, websocket.MessageText, messageType)
	require.Equal(t, "ping", string(message))
}

func TestHTTPForwardConnect(t *testing.T) {
	startForwardProxy(t)
	origin := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Write([]byte("secure"))
	}))
	defer origin.Close()
	client := proxyClient(t, clientPort)
	response, err := client.Get(origin.URL)
	require.NoError(t, err)
	body, err := io.ReadAll(response.Body)
	response.Body.Close()
	require.NoError(t, err)
	require.Equal(t, "secure", string(body))
}

func TestHTTPForwardHTTPSRejectsUntrustedOrigin(t *testing.T) {
	startForwardProxy(t)
	var clientHellos atomic.Int32
	origin := httptest.NewUnstartedServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		io.WriteString(writer, "secure")
	}))
	defer origin.Close()
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	now := time.Now()
	certificate := &x509.Certificate{
		SerialNumber: randomSerialNumber(t),
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
		IPAddresses:  []net.IP{origin.Listener.Addr().(*net.TCPAddr).IP},
	}
	der, err := x509.CreateCertificate(rand.Reader, certificate, certificate, &privateKey.PublicKey, privateKey)
	require.NoError(t, err)
	origin.TLS = &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: privateKey}},
		GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
			clientHellos.Add(1)
			return nil, nil
		},
	}
	origin.StartTLS()

	conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(clientPort))), 5*time.Second)
	require.NoError(t, err)
	defer conn.Close()
	require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
	request, err := http.NewRequest(http.MethodGet, origin.URL, nil)
	require.NoError(t, err)
	request.Close = true
	// WriteProxy sends absolute form instead of tunneling the HTTPS request via CONNECT.
	require.NoError(t, request.WriteProxy(conn))
	response, err := http.ReadResponse(std_bufio.NewReader(conn), request)
	require.NoError(t, err)
	defer response.Body.Close()
	require.Equal(t, http.StatusBadGateway, response.StatusCode)
	require.Equal(t, int32(1), clientHellos.Load())
}

func TestHTTPForwardHTTPSCertificateStore(t *testing.T) {
	const originName = "forward-origin.test"
	caPath, certPath, keyPath := createSelfSignedCertificate(t, originName)
	otherCAPath, _, _ := createSelfSignedCertificate(t, "replacement.test")
	certificate, err := tls.LoadX509KeyPair(certPath, keyPath)
	require.NoError(t, err)
	origin := httptest.NewUnstartedServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		io.WriteString(writer, request.TLS.ServerName)
	}))
	origin.TLS = &tls.Config{Certificates: []tls.Certificate{certificate}}
	origin.StartTLS()
	defer origin.Close()
	originAddr := origin.Listener.Addr().(*net.TCPAddr)
	originPort := uint16(originAddr.Port)

	// Use a fresh box registry so the trust store is local to this test.
	instance, err := box.New(box.Options{
		Context: include.Context(context.Background()),
		Options: option.Options{
			Log: &option.LogOptions{Level: "warning"},
			Certificate: &option.CertificateOptions{
				Store:           C.CertificateStoreNone,
				CertificatePath: []string{caPath},
			},
			Inbounds: []option.Inbound{{
				Type: C.TypeHTTP,
				Tag:  "https-forward",
				Options: &option.HTTPInboundOptions{
					ListenOptions: option.ListenOptions{
						Listen:     common.Ptr(badoption.Addr(localIP)),
						ListenPort: serverPort,
					},
					Version: []int{1},
				},
			}},
			Outbounds: []option.Outbound{
				{Type: C.TypeBlock, Tag: "block"},
				{Type: C.TypeDirect, Tag: "direct"},
			},
			Route: &option.RouteOptions{Rules: []option.Rule{{
				Type: C.RuleTypeDefault,
				DefaultOptions: option.DefaultRule{
					RawDefaultRule: option.RawDefaultRule{
						Inbound: []string{"https-forward"},
						// Both the HTTPS default and the explicit fixture port map to loopback.
						Port: []uint16{443, originPort},
					},
					RuleAction: option.RuleAction{
						Action: C.RuleActionTypeRoute,
						RouteOptions: option.RouteActionOptions{
							Outbound: option.OutboundReference{Tag: "direct"},
							RawRouteOptionsActionOptions: option.RawRouteOptionsActionOptions{
								OverrideAddress: originAddr.IP.String(),
								OverridePort:    originPort,
							},
						},
					},
				},
			}}},
		},
	})
	require.NoError(t, err)
	defer instance.Close()
	require.NoError(t, instance.Start())

	conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(serverPort))), 5*time.Second)
	require.NoError(t, err)
	defer conn.Close()
	reader := std_bufio.NewReader(conn)
	forward := func(authority string) (int, string) {
		t.Helper()
		require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
		// Write the absolute form directly so an empty explicit port is not normalized away.
		_, err := io.WriteString(conn, "GET https://"+authority+"/ HTTP/1.1\r\nHost: "+originName+"\r\n\r\n")
		require.NoError(t, err)
		response, err := http.ReadResponse(reader, nil)
		require.NoError(t, err)
		defer response.Body.Close()
		require.False(t, response.Close)
		body, err := io.ReadAll(response.Body)
		require.NoError(t, err)
		return response.StatusCode, string(body)
	}

	portString := strconv.Itoa(int(originPort))
	authority := net.JoinHostPort(originName, portString)
	status, body := forward(authority)
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, originName, body)
	status, body = forward(originName)
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, originName, body)
	for _, port := range []string{"65536", "0", ""} {
		status, _ = forward(net.JoinHostPort(originName, port))
		require.Equal(t, http.StatusBadRequest, status, "explicit port %q", port)
	}
	status, _ = forward(net.JoinHostPort("wrong-name.test", portString))
	require.Equal(t, http.StatusBadGateway, status)
	status, _ = forward(authority)
	require.Equal(t, http.StatusOK, status)

	// Replacing the store's CA must also stop reuse on this same client connection.
	otherCA, err := os.ReadFile(otherCAPath)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(caPath, otherCA, 0o600))
	deadline := time.Now().Add(5 * time.Second)
	for {
		status, _ = forward(authority)
		if status == http.StatusBadGateway {
			break
		}
		require.Equal(t, http.StatusOK, status)
		require.True(t, time.Now().Before(deadline), "origin is still trusted after certificate reload")
		time.Sleep(50 * time.Millisecond)
	}
}

func TestHTTPForwardLegacyClient(t *testing.T) {
	startForwardProxy(t)
	origin := newForwardOrigin(t)
	conn, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(int(clientPort)))
	require.NoError(t, err)
	defer conn.Close()
	reader := std_bufio.NewReader(conn)
	for i := 0; i < 2; i++ {
		_, err = conn.Write([]byte("GET " + origin.url("/hello") + " HTTP/1.0\r\nHost: " + origin.host() + "\r\nUser-Agent: \r\nProxy-Connection: keep-alive\r\n\r\n"))
		require.NoError(t, err)
		response, err := http.ReadResponse(reader, nil)
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, response.StatusCode)
		require.Equal(t, int64(5), response.ContentLength)
		require.Equal(t, "keep-alive", response.Header.Get("Connection"))
		body, err := io.ReadAll(response.Body)
		response.Body.Close()
		require.NoError(t, err)
		require.Equal(t, "hello", string(body))
	}
	_, err = conn.Write([]byte("GET " + origin.url("/chunked") + " HTTP/1.0\r\nHost: " + origin.host() + "\r\nProxy-Connection: keep-alive\r\n\r\n"))
	require.NoError(t, err)
	response, err := http.ReadResponse(reader, nil)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, response.StatusCode)
	require.Empty(t, response.TransferEncoding)
	require.Equal(t, int64(-1), response.ContentLength)
	require.True(t, response.Close)
	body, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	require.Equal(t, "chunkchunkchunk", string(body))
	_, err = reader.ReadByte()
	require.ErrorIs(t, err, io.EOF)
	require.Equal(t, int32(1), origin.connections.Load())
}

func TestHTTPForwardAuthRetry(t *testing.T) {
	startForwardProxy(t)
	origin := newForwardOrigin(t)
	conn, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(int(serverPort)))
	require.NoError(t, err)
	defer conn.Close()
	reader := std_bufio.NewReader(conn)
	_, err = conn.Write([]byte("GET " + origin.url("/hello") + " HTTP/1.1\r\nHost: " + origin.host() + "\r\nUser-Agent: \r\n\r\n"))
	require.NoError(t, err)
	response, err := http.ReadResponse(reader, nil)
	require.NoError(t, err)
	require.Equal(t, http.StatusProxyAuthRequired, response.StatusCode)
	require.Contains(t, response.Header.Get("Proxy-Authenticate"), "Basic")
	require.False(t, response.Close)
	_, err = io.ReadAll(response.Body)
	require.NoError(t, err)
	response.Body.Close()
	request, err := http.NewRequest(http.MethodGet, origin.url("/hello"), nil)
	require.NoError(t, err)
	request.Header.Set("User-Agent", "")
	request.Header.Set("Proxy-Authorization", "Basic c2VrYWk6cGFzc3dvcmQ=")
	err = request.WriteProxy(conn)
	require.NoError(t, err)
	response, err = http.ReadResponse(reader, request)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, response.StatusCode)
	body, err := io.ReadAll(response.Body)
	response.Body.Close()
	require.NoError(t, err)
	require.Equal(t, "hello", string(body))
	_, err = conn.Write([]byte("CONNECT " + origin.host() + " HTTP/1.1\r\nHost: " + origin.host() + "\r\nProxy-Authorization: Basic c2VrYWk6cGFzc3dvcmQ=\r\n\r\n"))
	require.NoError(t, err)
	response, err = http.ReadResponse(reader, nil)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, response.StatusCode)
	request, err = http.NewRequest(http.MethodGet, origin.url("/hello"), nil)
	require.NoError(t, err)
	request.Header.Set("User-Agent", "")
	err = request.Write(conn)
	require.NoError(t, err)
	response, err = http.ReadResponse(reader, request)
	require.NoError(t, err)
	body, err = io.ReadAll(response.Body)
	response.Body.Close()
	require.NoError(t, err)
	require.Equal(t, "hello", string(body))
}

func TestHTTPForwardUpdateUsers(t *testing.T) {
	alice := auth.User{Username: "alice", Password: "fixture-a"}
	bob := auth.User{Username: "bob", Password: "fixture-b"}
	server := startInstance(t, option.Options{
		Inbounds: []option.Inbound{{
			Type: C.TypeHTTP,
			Tag:  "http-in",
			Options: &option.HTTPInboundOptions{
				ListenOptions: option.ListenOptions{
					Listen:     common.Ptr(badoption.Addr(localIP)),
					ListenPort: serverPort,
				},
				Version: []int{1},
				Users:   []auth.User{alice},
			},
		}},
		Outbounds: []option.Outbound{{Type: C.TypeDirect}},
	})
	update := updatableInbound[auth.User](t, server, "http-in")
	origin := newForwardOrigin(t)
	conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(serverPort))), 5*time.Second)
	require.NoError(t, err)
	defer conn.Close()
	require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
	reader := std_bufio.NewReader(conn)
	forward := func(user auth.User, status int) {
		t.Helper()
		request, err := http.NewRequest(http.MethodGet, origin.url("/hello"), nil)
		require.NoError(t, err)
		request.Header.Set("User-Agent", "")
		if user.Username != "" {
			request.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(user.Username+":"+user.Password)))
		}
		require.NoError(t, request.WriteProxy(conn))
		response, err := http.ReadResponse(reader, request)
		require.NoError(t, err)
		defer response.Body.Close()
		require.Equal(t, status, response.StatusCode)
		body, err := io.ReadAll(response.Body)
		require.NoError(t, err)
		if status == http.StatusOK {
			require.Equal(t, "hello", string(body))
		}
	}
	forward(alice, http.StatusOK)
	require.NoError(t, update([]auth.User{bob}))
	forward(bob, http.StatusOK)
	require.NoError(t, update(nil))
	forward(auth.User{}, http.StatusProxyAuthRequired)
}

func TestHTTPForwardCloseOnError(t *testing.T) {
	startForwardProxy(t)
	conn, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(int(serverPort)))
	require.NoError(t, err)
	defer conn.Close()
	_, err = conn.Write([]byte("GET http://127.0.0.1:1/ HTTP/1.1\r\nHost: 127.0.0.1:1\r\nConnection: close\r\nProxy-Authorization: " + proxyAuthorization + "\r\n\r\n"))
	require.NoError(t, err)
	reader := std_bufio.NewReader(conn)
	response, err := http.ReadResponse(reader, nil)
	require.NoError(t, err)
	require.Equal(t, http.StatusBadGateway, response.StatusCode)
	require.True(t, response.Close)
	_, err = io.ReadAll(response.Body)
	require.NoError(t, err)
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err = reader.ReadByte()
	require.ErrorIs(t, err, io.EOF)
}

func TestHTTPForwardUserIsolation(t *testing.T) {
	startInstance(t, option.Options{
		Inbounds: []option.Inbound{
			{
				Type: C.TypeHTTP,
				Options: &option.HTTPInboundOptions{
					ListenOptions: option.ListenOptions{
						Listen:     common.Ptr(badoption.Addr(netip.IPv4Unspecified())),
						ListenPort: serverPort,
					},
					Users: []auth.User{
						{Username: "sekai", Password: "password"},
						{Username: "blocked", Password: "password"},
					},
				},
			},
		},
		Outbounds: []option.Outbound{
			{Type: C.TypeDirect},
			{Type: C.TypeBlock, Tag: "block"},
		},
		Route: &option.RouteOptions{
			Rules: []option.Rule{
				{
					Type: C.RuleTypeDefault,
					DefaultOptions: option.DefaultRule{
						RawDefaultRule: option.RawDefaultRule{
							AuthUser: []string{"blocked"},
						},
						RuleAction: option.RuleAction{
							Action:       C.RuleActionTypeRoute,
							RouteOptions: option.RouteActionOptions{Outbound: option.OutboundReference{Tag: "block"}},
						},
					},
				},
			},
		},
	})
	origin := newForwardOrigin(t)
	conn, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(int(serverPort)))
	require.NoError(t, err)
	defer conn.Close()
	reader := std_bufio.NewReader(conn)
	for _, authorization := range []string{proxyAuthorization, "Basic YmxvY2tlZDpwYXNzd29yZA==", proxyAuthorization} {
		_, err = conn.Write([]byte("GET " + origin.url("/hello") + " HTTP/1.1\r\nHost: " + origin.host() + "\r\nUser-Agent: \r\nProxy-Authorization: " + authorization + "\r\n\r\n"))
		require.NoError(t, err)
		response, err := http.ReadResponse(reader, nil)
		require.NoError(t, err)
		_, err = io.ReadAll(response.Body)
		require.NoError(t, err)
		response.Body.Close()
		if authorization == proxyAuthorization {
			require.Equal(t, http.StatusOK, response.StatusCode)
		} else {
			require.Equal(t, http.StatusBadGateway, response.StatusCode)
		}
		require.False(t, response.Close)
	}
	require.Equal(t, int32(2), origin.connections.Load())
}

func startEarlyResponseOrigin(t *testing.T) *net.TCPAddr {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	stop := make(chan struct{})
	t.Cleanup(func() {
		close(stop)
		listener.Close()
	})
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				reader := std_bufio.NewReader(conn)
				_, err := reader.ReadString('\n')
				if err == nil {
					_, err = textproto.NewReader(reader).ReadMIMEHeader()
				}
				if err != nil {
					return
				}
				_, err = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"))
				if err != nil {
					return
				}
				<-stop
			}()
		}
	}()
	return listener.Addr().(*net.TCPAddr)
}

func startHugeHeaderOrigin(t *testing.T) *net.TCPAddr {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() {
		listener.Close()
	})
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_, err := http.ReadRequest(std_bufio.NewReader(conn))
				if err != nil {
					return
				}
				_, err = conn.Write([]byte("HTTP/1.1 200 OK\r\nX-Padding: "))
				if err != nil {
					return
				}
				padding := bytes.Repeat([]byte("a"), 64<<10)
				for {
					_, err = conn.Write(padding)
					if err != nil {
						return
					}
				}
			}()
		}
	}()
	return listener.Addr().(*net.TCPAddr)
}

func TestHTTPForwardHugeUpstreamHeader(t *testing.T) {
	startForwardProxy(t)
	origin := startHugeHeaderOrigin(t)
	client := proxyClient(t, clientPort)
	response, err := client.Get("http://" + origin.String() + "/")
	require.NoError(t, err)
	response.Body.Close()
	require.Equal(t, http.StatusBadGateway, response.StatusCode)
}
