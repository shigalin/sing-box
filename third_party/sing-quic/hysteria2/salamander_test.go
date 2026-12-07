package hysteria2

import (
	"bytes"
	"errors"
	"testing"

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
