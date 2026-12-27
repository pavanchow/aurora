package trust

import (
	"bytes"
	"encoding/hex"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLocalPins(t *testing.T) {
	p := Pins{5: bytes.Repeat([]byte{0xab}, 48), 6: bytes.Repeat([]byte{0xcd}, 48)}
	path := filepath.Join(t.TempDir(), "devices.json")
	if err := NewFile(path, Encode(p)); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm()&0077 != 0 {
		t.Fatalf("pin file is missing or shared: %v", err)
	}
	if err := NewFile(path, nil); !errors.Is(err, os.ErrExist) {
		t.Fatalf("expected exclusive creation, got %v", err)
	}
	got, err := Read(path, 5, 6)
	if err != nil || !maps.EqualFunc(p, got, bytes.Equal) {
		t.Fatalf("pin round trip: %v", err)
	}
	canonical := string(Encode(p))
	for name, data := range map[string]string{
		"missing":   string(Encode(Pins{5: p[5]})),
		"extra":     string(Encode(Pins{0: p[5], 5: p[5], 6: p[6]})),
		"duplicate": strings.Replace(canonical, "{", "{\"PCR5\":\"\",", 1),
		"uppercase": strings.Replace(canonical, "ab", "AB", 1),
		"short":     strings.Replace(canonical, "ab", "", 1),
		"nonhex":    strings.Replace(canonical, "ab", "zz", 1),
		"trailing":  canonical + "{}",
	} {
		t.Run(name, func(t *testing.T) {
			if err := os.WriteFile(path, []byte(data), 0600); err != nil {
				t.Fatal(err)
			}
			if got, err := Read(path, 5, 6); err == nil || got != nil {
				t.Fatal("accepted invalid local pins")
			}
		})
	}
}

func TestParentMeasurement(t *testing.T) {
	id := "i-" + strings.Repeat("0", 17)
	got, err := Parent(id)
	const expected = "c3e17ae826c425385c565875ea609d40ef67e97b56ea21378d50e01518db2d3c8f7971787933f506564bb49e301e12ed"
	if err != nil || hex.EncodeToString(got) != expected {
		t.Fatalf("unexpected PCR4: %x, %v", got, err)
	}
	for _, bad := range []string{"", id[:len(id)-1], id + "0", id[2:], id + "\n", strings.Replace(id, "0", "A", 1)} {
		if p, err := Parent(bad); err == nil || p != nil {
			t.Fatal("accepted invalid parent identifier")
		}
	}
}
