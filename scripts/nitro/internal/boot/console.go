// Package boot frames a single NitroTPM result on an untrusted serial channel.
package boot

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"aurora.local/nitro/room"
	"aurora.local/winattest/guest"
)

const prefix = "AURORA-BOOT-1 "
const width = 120

func Binding(p guest.Profile, nonce, key []byte, id string) []byte {
	return room.Bind("uki/secure-setup-10/self-test-ok/exit", p, nonce, key, id)
}

func Encode(key, doc []byte) ([]byte, error) {
	if len(key) != 32 || len(doc) == 0 || len(doc) > 16384 {
		return nil, errors.New("invalid boot evidence size")
	}
	raw := append(bytes.Clone(key), doc...)
	data := base64.StdEncoding.EncodeToString(raw)
	var out bytes.Buffer
	fmt.Fprintf(&out, "%sBEGIN %d %x\n", prefix, len(raw), sha256.Sum256(raw))
	for i := 0; i < len(data); i += width {
		fmt.Fprintf(&out, "%s%03d %s\n", prefix, i/width, data[i:min(i+width, len(data))])
	}
	fmt.Fprintf(&out, "%sEND\n", prefix)
	return out.Bytes(), nil
}

func Decode(console []byte) (key, doc []byte, err error) {
	bad := errors.New("incomplete, repeated or malformed boot evidence")
	if len(console) > 256<<10 {
		return nil, nil, bad
	}
	lines := bytes.Split(bytes.ReplaceAll(console, []byte("\r\n"), []byte("\n")), []byte("\n"))
	var frame, data strings.Builder
	open, done := false, false
	for _, b := range lines {
		line := string(b)
		if !strings.Contains(line, prefix) && !open {
			continue
		}
		if done || !strings.HasPrefix(line, prefix) {
			return nil, nil, bad
		}
		frame.WriteString(line + "\n")
		rest := line[len(prefix):]
		switch {
		case !open:
			open = true
		case rest == "END":
			open = false
			done = true
		case len(rest) > 4 && len(rest) <= 4+width:
			data.WriteString(rest[4:])
		default:
			return nil, nil, bad
		}
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(data.String())
	if !done || err != nil || len(raw) <= 32 {
		return nil, nil, bad
	}
	canonical, err := Encode(raw[:32], raw[32:])
	if err != nil || frame.String() != string(canonical) {
		return nil, nil, bad
	}
	return raw[:32], raw[32:], nil
}
