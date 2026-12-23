package hysteria

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"testing"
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
