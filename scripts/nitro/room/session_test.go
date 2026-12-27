package room

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"testing"
	"testing/iotest"
)

type shortWriter struct{}

func (shortWriter) Write(b []byte) (int, error) { return len(b) - 1, nil }

func TestFrames(t *testing.T) {
	var wire bytes.Buffer
	for _, size := range []int{0, 32, 80, 16416} {
		data := bytes.Repeat([]byte{0x5a}, size)
		if err := Send(&wire, data); err != nil {
			t.Fatal(err)
		}
		if wire.Len() != 4+size || int(binary.BigEndian.Uint32(wire.Bytes())) != size {
			t.Fatalf("wrong frame header for %d bytes", size)
		}
		got, err := Receive(iotest.OneByteReader(&wire), size, size)
		if err != nil || !bytes.Equal(got, data) || wire.Len() != 0 {
			t.Fatalf("fragmented frame of %d bytes: %v", size, err)
		}
	}
	if err := Send(shortWriter{}, nil); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("short write: %v", err)
	}
	if err := Send(&wire, make([]byte, 16417)); err == nil || wire.Len() != 0 {
		t.Fatal("oversize frame sent")
	}
}

func TestInvalidFrames(t *testing.T) {
	for _, tc := range []struct {
		name     string
		data     []byte
		min, max int
	}{
		{"short-header", []byte{0, 0, 0}, 0, 80},
		{"short-body", []byte{0, 0, 0, 2, 1}, 0, 80},
		{"empty-nonce", []byte{0, 0, 0, 0}, 32, 32},
		{"long-envelope", append([]byte{0, 0, 0, 81}, make([]byte, 81)...), 0, 80},
		{"oversize", []byte{255, 255, 255, 255}, 0, 16416},
		{"invalid-limit", []byte{0, 0, 0, 0}, 0, 16417},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Receive(bytes.NewReader(tc.data), tc.min, tc.max); err == nil {
				t.Fatal("invalid frame accepted")
			}
		})
	}
}

func TestEnvelopeBoundary(t *testing.T) {
	for _, size := range []int{1, 79, 81} {
		if _, err := new(Room).Finish(Fresh(), make([]byte, size)); err == nil {
			t.Fatalf("accepted envelope of %d bytes", size)
		}
	}
	for _, pair := range [][2][]byte{{Fresh(), nil}, {nil, Fresh()}, {make([]byte, 32), Fresh()}} {
		if box, proof, err := Seal(pair[0], pair[1]); err == nil || box != nil || proof != nil {
			t.Fatal("accepted invalid binding or recipient")
		}
	}
}
