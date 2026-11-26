package hysteria

import (
	"bytes"
	"errors"
	"net"
	"testing"
	"time"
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

func TestXPlusClientConnWritePreservesPayload(t *testing.T) {
	t.Parallel()
	for _, closed := range []bool{false, true} {
		name := "success"
		if closed {
			name = "closed"
		}
		t.Run(name, func(t *testing.T) {
			peer, client := newXPlusClientTestPair(t)
			wrapped := NewXPlusClientConn(client, []byte("test-password"))
			codec := NewXPlusCodec([]byte("test-password"))
			if closed {
				if err := client.Close(); err != nil {
					t.Fatal(err)
				}
			}
			want := bytes.Repeat([]byte("client payload"), 6)
			payload := bytes.Clone(want)
			for range 2 {
				n, err := wrapped.Write(payload)
				if !bytes.Equal(payload, want) {
					t.Error("Write modified the slice passed by the caller")
				}
				if closed {
					if n != 0 || err == nil {
						t.Fatalf("closed Write = (%d, %v), want (0, error)", n, err)
					}
					continue
				}
				if n != len(want) || err != nil {
					t.Fatalf("Write = (%d, %v), want (%d, nil)", n, err, len(want))
				}
				buffer := make([]byte, 256)
				n, _, err = peer.ReadFrom(buffer)
				if err != nil {
					t.Fatalf("ReadFrom error = %v", err)
				}
				decoded, ok := codec.Decode(buffer[:n], nil)
				if !ok || !bytes.Equal(decoded, want) {
					t.Fatalf("Decode = (%q, %v), want (%q, true)", decoded, ok, want)
				}
			}
		})
	}
}

func newXPlusClientTestPair(t *testing.T) (net.PacketConn, net.Conn) {
	t.Helper()
	peer, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = peer.Close() })
	client, err := net.Dial("udp4", peer.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	if err = client.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if err = peer.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	return peer, client
}
