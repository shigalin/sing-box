package http

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func withHandshakeTimeout(t *testing.T, d time.Duration) {
	t.Helper()
	previous := handshakeTimeout
	handshakeTimeout = d
	t.Cleanup(func() { handshakeTimeout = previous })
}

func http1Client(t *testing.T, server net.Listener) *Client {
	t.Helper()
	client, err := NewClient(ClientOptions{Dialer: N.SystemDialer, Server: M.SocksaddrFromNet(server.Addr()), Version: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	return client
}

func listenHandshake(t *testing.T, serve func(net.Conn)) net.Listener {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { conn.Close() })
			go serve(conn)
		}
	}()
	return listener
}

func TestHTTP1ConnectBoundsStalledHandshake(t *testing.T) {
	withHandshakeTimeout(t, 200*time.Millisecond)
	// The server accepts TCP and never answers the CONNECT request.
	client := http1Client(t, listenHandshake(t, func(net.Conn) {}))
	done := make(chan error, 1)
	go func() {
		// The route dials with a context that has no deadline.
		conn, err := client.DialContext(context.Background(), N.NetworkTCP, M.ParseSocksaddr("example.com:443"))
		if conn != nil {
			conn.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("CONNECT to a silent server succeeded")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("CONNECT to a silent server still running after 5s; want it ended near 200ms")
	}
}

func TestHTTP1ConnectionOutlivesHandshakeTimeout(t *testing.T) {
	withHandshakeTimeout(t, 200*time.Millisecond)
	client := http1Client(t, listenHandshake(t, func(conn net.Conn) {
		reader := bufio.NewReader(conn)
		request, err := http.ReadRequest(reader)
		if err != nil || request.Method != http.MethodConnect {
			return
		}
		conn.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n"))
		io.Copy(conn, reader)
	}))
	conn, err := client.DialContext(context.Background(), N.NetworkTCP, M.ParseSocksaddr("example.com:443"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	time.Sleep(400 * time.Millisecond)
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatalf("write after the handshake timeout: %v", err)
	}
	reply := make([]byte, 4)
	if _, err := io.ReadFull(conn, reply); err != nil || string(reply) != "ping" {
		t.Fatalf("echo after the handshake timeout = %q, %v", reply, err)
	}
}

func TestHTTP2ConnectBoundsStalledHandshake(t *testing.T) {
	withHandshakeTimeout(t, time.Second)
	// The server completes the HTTP/2 session and never answers the CONNECT request.
	release := make(chan struct{})
	requested := make(chan struct{}, 1)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		requested <- struct{}{}
		<-release
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	t.Cleanup(server.Close)
	t.Cleanup(func() { close(release) })
	address := M.SocksaddrFromNet(server.Listener.Addr())
	client, err := NewClientWithTLS(t.Context(), log.StdLogger(), N.SystemDialer,
		option.ServerOptions{Server: address.AddrString(), ServerPort: address.Port},
		option.OutboundTLSOptions{Enabled: true, Insecure: true},
		nil, ClientOptions{Version: 2, DisableVersionFallback: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	done := make(chan error, 1)
	go func() {
		conn, err := client.DialContext(context.Background(), N.NetworkTCP, M.ParseSocksaddr("example.com:443"))
		if conn != nil {
			conn.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("CONNECT without a response succeeded")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("CONNECT without a response still running after 5s; want it ended near 1s")
	}
	select {
	case <-requested:
	default:
		t.Fatal("server did not receive the CONNECT request")
	}
}
