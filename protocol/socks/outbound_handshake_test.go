package socks

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/protocol/socks"
)

func withHandshakeTimeout(t *testing.T, d time.Duration) {
	t.Helper()
	previous := handshakeTimeout
	handshakeTimeout = d
	t.Cleanup(func() { handshakeTimeout = previous })
}

func testOutbound(t *testing.T, server net.Listener) *Outbound {
	t.Helper()
	return &Outbound{
		logger: logger.NOP(),
		client: socks.NewClient(N.SystemDialer, M.SocksaddrFromNet(server.Addr()), socks.Version5, "", ""),
	}
}

// stalledServer accepts TCP connections and never answers.
func stalledServer(t *testing.T) net.Listener {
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
		}
	}()
	return listener
}

// echoServer completes a SOCKS5 CONNECT without authentication and echoes.
func echoServer(t *testing.T) net.Listener {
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
			go func() {
				defer conn.Close()
				header := make([]byte, 2)
				if _, err := io.ReadFull(conn, header); err != nil {
					return
				}
				if _, err := io.ReadFull(conn, make([]byte, header[1])); err != nil {
					return
				}
				conn.Write([]byte{5, 0})
				request := make([]byte, 4)
				if _, err := io.ReadFull(conn, request); err != nil {
					return
				}
				switch request[3] {
				case 1:
					io.ReadFull(conn, make([]byte, 4+2))
				case 4:
					io.ReadFull(conn, make([]byte, 16+2))
				case 3:
					length := make([]byte, 1)
					io.ReadFull(conn, length)
					io.ReadFull(conn, make([]byte, int(length[0])+2))
				}
				conn.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
				io.Copy(conn, conn)
			}()
		}
	}()
	return listener
}

func TestOutboundBoundsStalledHandshake(t *testing.T) {
	withHandshakeTimeout(t, 200*time.Millisecond)
	outbound := testOutbound(t, stalledServer(t))
	destination := M.ParseSocksaddr("example.com:443")
	for name, dial := range map[string]func(context.Context) error{
		"tcp": func(ctx context.Context) error {
			conn, err := outbound.DialContext(ctx, N.NetworkTCP, destination)
			if conn != nil {
				conn.Close()
			}
			return err
		},
		"udp": func(ctx context.Context) error {
			conn, err := outbound.ListenPacket(ctx, destination)
			if conn != nil {
				conn.Close()
			}
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			// The route dials with a context that has no deadline.
			done := make(chan error, 1)
			go func() { done <- dial(context.Background()) }()
			select {
			case err := <-done:
				if err == nil {
					t.Fatal("handshake with a silent server succeeded")
				}
			case <-time.After(5 * time.Second):
				t.Fatal("handshake with a silent server still running after 5s; want it ended near 200ms")
			}
		})
	}
}

func TestOutboundConnectionOutlivesHandshakeTimeout(t *testing.T) {
	withHandshakeTimeout(t, 200*time.Millisecond)
	outbound := testOutbound(t, echoServer(t))
	conn, err := outbound.DialContext(context.Background(), N.NetworkTCP, M.ParseSocksaddr("example.com:443"))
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
