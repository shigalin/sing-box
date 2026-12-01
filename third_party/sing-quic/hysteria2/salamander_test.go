package hysteria2

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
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

	"golang.org/x/crypto/blake2b"
)

func TestSalamanderCodecRoundTripAndSlicePreservation(t *testing.T) {
	t.Parallel()

	sender := NewSalamanderCodec([]byte("test-password"))
	receiver := NewSalamanderCodec([]byte("test-password"))
	want := bytes.Repeat([]byte("packet payload"), 6)
	payload := bytes.Clone(want)
	for range 2 {
		var wire []byte
		if err := sender.Encode(payload, func(datagram []byte) error {
			wire = bytes.Clone(datagram)
			return nil
		}); err != nil {
			t.Fatalf("Encode error = %v", err)
		}
		if !bytes.Equal(payload, want) {
			t.Fatal("Encode modified the slice passed by the caller")
		}
		if len(wire) != salamanderSaltLen+len(want) {
			t.Fatalf("wire packet length = %d, want %d", len(wire), salamanderSaltLen+len(want))
		}
		key := blake2b.Sum256(append([]byte("test-password"), wire[:salamanderSaltLen]...))
		for i, value := range want {
			if wire[salamanderSaltLen+i] != value^key[i%len(key)] {
				t.Fatalf("wire payload byte %d does not match the Salamander format", i)
			}
		}
		decoded, ok := receiver.Decode(wire, nil)
		if !ok || !bytes.Equal(decoded, want) {
			t.Fatalf("Decode = (%q, %v), want (%q, true)", decoded, ok, want)
		}
	}

	writeErr := errors.New("write failed")
	if err := sender.Encode(payload, func([]byte) error { return writeErr }); err != writeErr {
		t.Fatalf("Encode error = %v, want %v", err, writeErr)
	}
	if !bytes.Equal(payload, want) {
		t.Fatal("Encode modified the caller slice on write failure")
	}

	for _, length := range []int{0, 1, salamanderSaltLen - 1, salamanderSaltLen} {
		if decoded, ok := receiver.Decode(make([]byte, length), nil); ok || decoded != nil {
			t.Fatalf("%d-byte packet: Decode = (%q, %v), want (nil, false)", length, decoded, ok)
		}
	}
}

type salamanderCloseOnEncodeCodec struct {
	*SalamanderCodec
	closeOnce sync.Once
	closeFn   func() error

	mu          sync.Mutex
	encodeCalls int
	writeErr    error
	mutated     bool
}

func (c *salamanderCloseOnEncodeCodec) Encode(b []byte, write func(datagram []byte) error) error {
	want := bytes.Clone(b)
	c.closeOnce.Do(func() { _ = c.closeFn() })
	var innerWriteErr error
	err := c.SalamanderCodec.Encode(b, func(datagram []byte) error {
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

func TestSalamanderTransportClosedSocketAndShortPackets(t *testing.T) {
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
		spy := &salamanderCloseOnEncodeCodec{
			SalamanderCodec: NewSalamanderCodec(password),
			closeFn:         client.Close,
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		conn, err := qtls.DialTransport(
			ctx,
			quic.WrapConnected(client),
			client.RemoteAddr(),
			&tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h3"}},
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
			t.Fatal("SalamanderCodec.Encode was not called before DialTransport failed")
		}
		if writeErr == nil {
			t.Fatal("underlying closed-socket write did not return an error")
		}
		if mutated {
			t.Fatal("SalamanderCodec.Encode modified the caller slice on closed-socket write failure")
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
			PacketCodec: NewSalamanderCodec(password),
		}
		serverTransport.SetSingleUse(true)
		defer serverTransport.Close()
		listener, err := serverTransport.Listen(newSalamanderTestTLSConfig(t), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()

		clientConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer clientConn.Close()
		noise, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer noise.Close()
		// Deliver short datagrams to both server and client UDP sockets before
		// starting the handshake to cover real-socket Decode rejection on both sides.
		for _, length := range []int{0, 1, salamanderSaltLen - 1, salamanderSaltLen} {
			if _, err = noise.WriteTo(make([]byte, length), serverConn.LocalAddr()); err != nil {
				t.Fatal(err)
			}
			if _, err = noise.WriteTo(make([]byte, length), clientConn.LocalAddr()); err != nil {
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

		dialed, err := qtls.DialTransport(
			ctx,
			clientConn,
			serverConn.LocalAddr(),
			&tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h3"}},
			nil,
			NewSalamanderCodec(password),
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

func newSalamanderTestTLSConfig(t *testing.T) *tls.Config {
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
		NextProtos:   []string{"h3"},
	}
}
