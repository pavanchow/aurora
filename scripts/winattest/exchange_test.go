package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"encoding/hex"
	"os"
	"testing"
	"time"

	"aurora.local/winattest/guest"
)

func TestSessionGuest(t *testing.T) {
	path := os.Getenv("ATTESTED_ELF")
	if path == "" {
		t.Skip("set ATTESTED_ELF to the opt-in guest")
	}
	qemu := os.Getenv("QEMU")
	if qemu == "" {
		qemu = "qemu-system-aarch64"
	}
	image, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	p, err := guest.Inspect(image)
	if err != nil {
		t.Fatal(err)
	}
	var firstLine []byte
	seen := make(map[string]bool)
	for _, tc := range []string{"valid", "fresh", "replay", "context", "enc", "ciphertext", "tag", "framing", "withheld"} {
		t.Run(tc, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 35*time.Second)
			defer cancel()
			vm, err := guest.Start(ctx, qemu, image)
			if err != nil {
				t.Fatal(err)
			}
			defer vm.Close()
			if err = vm.Resume(p); err != nil {
				t.Fatal(err)
			}
			public, err := guestPublic(vm)
			if err != nil {
				t.Fatal(err)
			}
			if seen[string(public)] {
				t.Fatal("session key reused")
			}
			seen[string(public)] = true
			info, token := random32(), random32()
			box, err := seal(public, info, token)
			if err != nil {
				t.Fatal(err)
			}
			line := append(hex.AppendEncode(hex.AppendEncode(nil, info), box.Ciphertext), '\n')
			switch tc {
			case "valid", "fresh":
				if tc == "valid" {
					firstLine = bytes.Clone(line)
				}
				r, err := finish(vm, info, box)
				if err != nil || !r.Shutdown || !hmac.Equal(r.Proof, proof(token, info)) {
					t.Fatalf("no proof or shutdown: %v", err)
				}
				return
			case "withheld":
				r, err := finish(vm, nil, envelope{})
				if err != nil || !r.Shutdown || r.Proof != nil {
					t.Fatalf("no denied shutdown: %v", err)
				}
				return
			case "replay":
				if firstLine == nil {
					t.Fatal("missing replay positive control")
				}
				line = firstLine
			case "framing":
				line[len(line)-2] = 'F'
			default:
				offset := map[string]int{"context": 0, "enc": 64, "ciphertext": 128, "tag": 192}[tc]
				if line[offset] == '1' {
					line[offset] = '2'
				} else {
					line[offset] = '1'
				}
			}
			if err = vm.Send(line); err != nil {
				t.Fatal(err)
			}
			log, err := vm.Until("caches flushed")
			if err != nil || !bytes.HasPrefix(log, []byte("[attest] denied\r\n")) ||
				!bytes.Contains(log, []byte("[wipe] scrubbed ")) || bytes.Contains(log, []byte("[attest] proof ")) ||
				bytes.Contains(log, []byte("[shell]")) || bytes.Contains(log, token) || bytes.Contains(log, line) {
				t.Fatalf("unexpected refusal: %v", err)
			}
			if err = vm.Wait(); err != nil {
				t.Fatal(err)
			}
		})
	}
}
