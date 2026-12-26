package boot

import (
	"bytes"
	"strings"
	"testing"

	"aurora.local/winattest/guest"
)

func TestSerial(t *testing.T) {
	key := bytes.Repeat([]byte{1}, 32)
	doc := bytes.Repeat([]byte{2}, 8192)
	b, err := Encode(key, doc)
	if err != nil {
		t.Fatal(err)
	}
	frame := string(b)
	console := "UEFI\r\n" + strings.ReplaceAll(frame, "\n", "\r\n") + "power down\n"
	got, raw, err := Decode([]byte(console))
	if err != nil || !bytes.Equal(got, key) || !bytes.Equal(raw, doc) {
		t.Fatal("failed framing round trip", err)
	}
	for _, bad := range []string{
		frame + frame, frame[:len(frame)-6], strings.Replace(frame, "002 ", "012 ", 1),
		strings.Replace(frame, "BEGIN", "WRONG", 1), strings.Replace(frame, "000 A", "000 B", 1),
		strings.Replace(frame, "001 ", "001 !", 1), strings.Replace(frame, "END", "END!", 1),
		strings.Replace(frame, "\n", "\nforeign message\n", 1), "UKI SecureBoot=1 SetupMode=0",
		strings.Repeat(".", 256<<10) + console,
	} {
		if _, _, err = Decode([]byte(bad)); err == nil {
			t.Fatal("accepted corrupt or ambiguous serial output")
		}
	}
	for _, n := range []int{0, 16385} {
		if _, err := Encode(key, make([]byte, n)); err == nil {
			t.Fatal("accepted invalid document size")
		}
	}
}

func TestBinding(t *testing.T) {
	p := guest.Profile{Bytes: 42}
	nonce, key := []byte("challenge"), []byte("guest key")
	first := Binding(p, nonce, key, "instance")
	for _, other := range [][]byte{Binding(p, key, nonce, "instance"), Binding(p, nonce, key, "other"), Binding(guest.Profile{}, nonce, key, "instance")} {
		if bytes.Equal(first, other) {
			t.Fatal("unbound launch")
		}
	}
}
