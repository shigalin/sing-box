package hysteria

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math/big"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/quic-go"
	qtls "github.com/sagernet/sing-quic"
)

func TestXPlusCodecRoundTripAndSlicePreservation(t *testing.T) {
	t.Parallel()
	codec := NewXPlusCodec([]byte("test-password"))
	want := bytes.Repeat([]byte("packet payload"), 6)
	payload := bytes.Clone(want)
	var wire []byte
	err := codec.Encode(payload, func(datagram []byte) error {
		wire = bytes.Clone(datagram)
		return nil
	})
	if err != nil {
		t.Fatalf("Encode error = %v", err)
	}
	if !bytes.Equal(payload, want) {
		t.Fatal("Encode modified the slice passed by the caller")
	}
	if len(wire) != xplusSaltLen+len(want) {
		t.Fatalf("wire packet length = %d, want %d", len(wire), xplusSaltLen+len(want))
	}
	key := sha256.Sum256(append([]byte("test-password"), wire[:xplusSaltLen]...))
	for i, value := range want {
		if wire[xplusSaltLen+i] != value^key[i%len(key)] {
			t.Fatalf("wire payload byte %d does not match the XPlus format", i)
		}
	}
	decoded, ok := codec.Decode(wire, nil)
	if !ok || !bytes.Equal(decoded, want) {
		t.Fatalf("Decode = (%q, %v), want (%q, true)", decoded, ok, want)
	}

	writeErr := errors.New("write failed")
	if err = codec.Encode(payload, func([]byte) error { return writeErr }); err != writeErr {
		t.Fatalf("Encode error = %v, want %v", err, writeErr)
	}
	if !bytes.Equal(payload, want) {
		t.Fatal("Encode modified caller slice on error")
	}

	for _, length := range []int{0, 1, xplusSaltLen - 1, xplusSaltLen} {
		if out, ok := codec.Decode(make([]byte, length), nil); ok || out != nil {
			t.Fatalf("%d-byte packet: Decode = (%q, %v), want (nil, false)", length, out, ok)
		}
	}
}

type xplusCloseOnEncodeCodec struct {
	*XPlusCodec
	closeOnce sync.Once
	closeFn   func() error

	mu          sync.Mutex
	encodeCalls int
	writeErr    error
	mutated     bool
}

func (c *xplusCloseOnEncodeCodec) Encode(b []byte, write func(datagram []byte) error) error {
	want := bytes.Clone(b)
	c.closeOnce.Do(func() { _ = c.closeFn() })
	var innerWriteErr error
	err := c.XPlusCodec.Encode(b, func(datagram []byte) error {
		innerWriteErr = write(datagram)
		return innerWriteErr
	})
	c.mu.Lock()
	c.encodeCalls++
	if c.writeErr == nil && innerWriteErr != nil {
		c.writeErr = innerWriteErr
	}
	if !bytes.Equal(b, want) {
		c.mutated = true
	}
	c.mu.Unlock()
	return err
}

func TestXPlusTransportClosedSocketAndShortPackets(t *testing.T) {
	t.Parallel()
	password := []byte("test-password")

	t.Run("closed_socket_write", func(t *testing.T) {
		t.Parallel()
		peer, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer peer.Close()
		client, err := net.Dial("udp4", peer.LocalAddr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		spy := &xplusCloseOnEncodeCodec{
			XPlusCodec: NewXPlusCodec(password),
			closeFn:    client.Close,
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		conn, err := qtls.DialTransport(
			ctx,
			quic.WrapConnected(client),
			client.RemoteAddr(),
			&tls.Config{InsecureSkipVerify: true, NextProtos: []string{"hysteria"}},
			nil,
			spy,
			false,
		)
		if conn != nil {
			_ = conn.CloseWithError(0, "")
		}
		if err == nil {
			t.Fatal("DialTransport on closed socket unexpectedly succeeded")
		}
		if errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("DialTransport on closed socket timed out instead of failing promptly: %v", err)
		}
		spy.mu.Lock()
		encodeCalls, writeErr, mutated := spy.encodeCalls, spy.writeErr, spy.mutated
		spy.mu.Unlock()
		if encodeCalls == 0 {
			t.Fatal("XPlusCodec.Encode was not called before DialTransport failed")
		}
		if writeErr == nil {
			t.Fatal("underlying closed-socket write did not return an error")
		}
		if mutated {
			t.Fatal("XPlusCodec.Encode modified the caller slice on closed-socket write failure")
		}
	})

	t.Run("short_packets_over_socket", func(t *testing.T) {
		t.Parallel()
		serverConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer serverConn.Close()
		serverTransport := &quic.Transport{
			Conn:        serverConn,
			PacketCodec: NewXPlusCodec(password),
		}
		serverTransport.SetSingleUse(true)
		defer serverTransport.Close()
		listener, err := serverTransport.Listen(newXPlusTestTLSConfig(t), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()

		noise, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer noise.Close()
		for _, length := range []int{0, 1, xplusSaltLen - 1, xplusSaltLen} {
			if _, err = noise.WriteTo(make([]byte, length), serverConn.LocalAddr()); err != nil {
				t.Fatal(err)
			}
		}

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		acceptErr := make(chan error, 1)
		go func() {
			accepted, err := listener.Accept(ctx)
			if err == nil {
				_ = accepted.CloseWithError(0, "")
			}
			acceptErr <- err
		}()

		clientConn, err := net.Dial("udp4", serverConn.LocalAddr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer clientConn.Close()
		dialed, err := qtls.DialTransport(
			ctx,
			quic.WrapConnected(clientConn),
			clientConn.RemoteAddr(),
			&tls.Config{InsecureSkipVerify: true, NextProtos: []string{"hysteria"}},
			nil,
			NewXPlusCodec(password),
			false,
		)
		if err != nil {
			t.Fatalf("DialTransport after short packets failed: %v", err)
		}
		defer dialed.CloseWithError(0, "")
		if err = <-acceptErr; err != nil {
			t.Fatalf("Accept after short packets failed: %v", err)
		}
	})
}

func newXPlusTestTLSConfig(t *testing.T) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		NextProtos:   []string{"hysteria"},
	}
}
