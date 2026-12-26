//go:build darwin || linux

package main

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"github.com/google/go-attestation/attest"
)

// Interpose only in the test binary. All acceptance decisions stay in the production peers.
type trial struct {
	messages
	name            string
	last            *trial
	key, public     []byte
	grant           proceed
	quote           attest.Quote
	boot            bootEvidence
	changed, denied bool
	sent            int
}

func (c *trial) send(data any) error {
	switch x := data.(type) {
	case request:
		if c.name == "damaged-approval" {
			a := *x.Launch
			a.Signature = bytes.Clone(a.Signature)
			a.Signature[0] ^= 1
			x.Launch = &a
			c.changed = true
			return c.messages.send(x)
		}
	case proceed:
		c.grant = x
		if c.name == "old-grant" {
			c.changed = true
			return c.messages.send(c.last.grant)
		}
	case envelope:
		c.sent += len(x.Ciphertext)
	}
	return c.messages.send(data)
}

func (c *trial) receive(data any) error {
	if err := c.messages.receive(data); err != nil {
		return err
	}
	switch x := data.(type) {
	case *identity:
		c.key = x.AK.Public
		switch c.name {
		case "different-EK":
			x.EK[0] ^= 1
		case "AK-creation":
			x.AK.CreateSignature[15] ^= 1
		default:
			return nil
		}
	case *evidence:
		c.boot = x.Boot
		switch c.name {
		case "activation":
			x.Proof[0] ^= 1
		case "platform-signature":
			x.Quote.Signature[10] ^= 1
		case "PCR-value":
			x.Boot.PCRs[1].Digest[0] ^= 1
		case "log-swap":
			x.Boot.Log[len(x.Boot.Log)-1] ^= 1
		default:
			return nil
		}
	case *session:
		c.public, c.quote = x.Public, x.Quote
		switch c.name {
		case "guest-key":
			x.Public[0] ^= 1
		case "old-session-quote":
			x.Quote = c.last.quote
		case "session-signature":
			x.Quote.Signature[10] ^= 1
		default:
			return nil
		}
	case *receipt:
		c.denied = x.Shutdown && x.Proof == nil
		if c.name != "proof" {
			return nil
		}
		x.Proof[0] ^= 1
	default:
		return nil
	}
	c.changed = true
	return nil
}

func TestHardware(t *testing.T) {
	transport := os.Getenv("AURORA_COLLECTOR")
	if transport == "" {
		t.Skip("requires an independently provisioned Windows collector")
	}
	i, closeIssuer, err := openIssuer(false)
	if err != nil {
		t.Fatal(err)
	}
	defer closeIssuer()
	defer clear(i.key)
	a, err := i.current(i.mark.Sequence)
	if err != nil {
		t.Fatal(err)
	}
	var first *trial
	for _, tc := range []struct {
		name, reason string
		sent         int
		resumed      bool
	}{
		{"release", "", 80, true},
		{"fresh", "", 80, true},
		{"damaged-approval", "unapproved launch plan", 0, false},
		{"different-EK", "device differs", 0, false},
		{"AK-creation", "AK creation", 0, false},
		{"activation", "activation proof", 0, false},
		{"platform-signature", "TPM signature", 0, false},
		{"PCR-value", "PCR digest", 0, false},
		{"log-swap", "quote type", 0, false},
		{"old-grant", "no fresh resume grant", 0, false},
		{"guest-key", "withheld before release", 0, true},
		{"old-session-quote", "withheld before release", 0, true},
		{"session-signature", "withheld before release", 0, true},
		{"proof", "guest key confirmation", 80, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if first == nil && tc.name != "release" {
				t.Fatal("missing positive control")
			}
			v := verifier{issuer: i, request: request{Nonce: random32(), Launch: a}}
			c := &trial{name: tc.name, last: first}
			err := communicate([]string{transport}, func(w messages) error {
				c.messages = w
				return v.verify(c)
			})
			if tc.reason == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else if !c.changed || err == nil || !strings.Contains(err.Error(), tc.reason) {
				t.Fatalf("expected %s; got %v", tc.reason, err)
			}
			if c.sent != tc.sent || (len(c.public) > 0) != tc.resumed || c.denied != (tc.resumed && tc.sent == 0) {
				t.Fatalf("wrong release result: bytes=%d key=%t denied=%t", c.sent, len(c.public) > 0, c.denied)
			}
			if first == nil {
				first = c
				checkReplay(t, c.boot)
			} else if len(c.key) > 0 && bytes.Equal(c.key, first.key) || len(c.public) > 0 && bytes.Equal(c.public, first.public) {
				t.Fatal("key reused")
			}
			t.Logf("session key observed=%t ciphertext bytes=%d denial and shutdown=%t", tc.resumed, c.sent, c.denied)
		})
	}
}

func checkReplay(t *testing.T, b bootEvidence) {
	t.Helper()
	log := bytes.Clone(b.Log)
	// Corrupt just the SecureBoot value, preserving its original event digest.
	name := []byte("S\x00e\x00c\x00u\x00r\x00e\x00B\x00o\x00o\x00t\x00")
	offset := bytes.Index(log, name)
	if offset < 0 || offset+len(name) >= len(log) || log[offset+len(name)] != 1 {
		t.Fatal("missing SecureBoot positive control")
	}
	log[offset+len(name)] = 0
	if _, _, err := checkBoot(nil, bootEvidence{b.PCRs, log}); err == nil || !strings.Contains(err.Error(), "Secure Boot policy") {
		t.Fatalf("unverified SecureBoot variable: %v", err)
	}
	b.PCRs[0].Digest[0] ^= 1
	if _, _, err := checkBoot(nil, b); err == nil || !strings.Contains(err.Error(), "replay") {
		t.Fatal("altered PCR replay accepted")
	}
	t.Log("altered SecureBoot variable and mismatched replay rejected")
}
