package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"aurora.local/nitro/evidence"
	"aurora.local/nitro/internal/trust"
	"aurora.local/nitro/room"
)

type mockClaims struct {
	Nonce, Binding []byte
	evidence.Document
}

type mockSandbox struct {
	key []byte
	doc evidence.Document
}

func newSandbox() mockSandbox {
	pins := trust.Pins{}
	for _, i := range []int{0, 1, 2, 4, 5, 6} {
		pins[i] = bytes.Repeat([]byte{byte(i + 1)}, 48)
	}
	return mockSandbox{room.Fresh(), evidence.Document{ModuleID: "fixture", Timestamp: 2, PCRs: pins}}
}

func (s mockSandbox) mac(data []byte) []byte {
	h := hmac.New(sha256.New, s.key)
	h.Write(data)
	return h.Sum(nil)
}

func (s mockSandbox) attest(nonce, binding []byte) ([]byte, error) {
	b, err := json.Marshal(mockClaims{nonce, binding, s.doc})
	return append(b, s.mac(b)...), err
}

func (s mockSandbox) check(raw []byte, want evidence.Policy) (*evidence.Document, error) {
	n := len(raw) - sha256.Size
	if n <= 0 || !hmac.Equal(raw[n:], s.mac(raw[:n])) {
		return nil, evidence.ErrSignature
	}
	var c mockClaims
	if err := json.Unmarshal(raw[:n], &c); err != nil {
		return nil, err
	}
	if want.Kind != "sandbox" || !bytes.Equal(c.Nonce, want.Nonce) || !bytes.Equal(c.Binding, want.UserData) {
		return nil, evidence.ErrBinding
	}
	for i, value := range want.PCRs {
		if !bytes.Equal(c.PCRs[i], value) {
			return nil, evidence.ErrPCR
		}
	}
	return &c.Document, nil
}

func (s mockSandbox) start(t *testing.T, tr trial) []byte {
	t.Helper()
	nonce, key := room.Fresh(), room.Fresh()
	doc, err := s.attest(nonce, room.Bind("start", tr.profile, nonce, key))
	if err != nil {
		t.Fatal(err)
	}
	return slices.Concat(nonce, key, doc)
}

func TestAuthorize(t *testing.T) {
	s := newSandbox()
	tr := trial{pins: maps.Clone(s.doc.PCRs)}
	start := s.start(t, tr)
	packet := start[32:]
	want := evidence.Policy{Kind: "sandbox", PCRs: tr.pins, Nonce: start[:32],
		UserData: room.Bind("start", tr.profile, start[:32], packet[:32])}
	tr.replay = s.start(t, tr)
	for _, name := range []string{"issue", "enroll", "nonce", "key", "signature", "replay", "proof", "receipt"} {
		t.Run(name, func(t *testing.T) {
			tr.name = name
			first, issue, err := tr.authorize(packet, want, s.check)
			if err != nil || first == nil || issue != (name == "issue" || name == "proof" || name == "receipt") {
				t.Fatalf("issue=%t, error=%v", issue, err)
			}
			if _, issue, err = tr.authorize(change(packet), want, s.check); err == nil || issue {
				t.Fatal("unauthenticated current launch accepted")
			}
		})
	}
	tr.name = "replay"
	for _, capture := range [][]byte{nil, start, change(tr.replay)} {
		tr.replay = capture
		if _, issue, err := tr.authorize(packet, want, s.check); err == nil || issue {
			t.Fatal("invalid prior launch counted as a replay control")
		}
	}
}

func TestImagePins(t *testing.T) {
	s := newSandbox()
	tr := trial{name: "image", pins: maps.Clone(s.doc.PCRs)}
	tr.other = trust.Pins{0: change(tr.pins[0]), 1: change(tr.pins[1]), 2: tr.pins[2], 6: change(tr.pins[6])}
	maps.Copy(s.doc.PCRs, tr.other)
	start := s.start(t, tr)
	want := evidence.Policy{Kind: "sandbox", PCRs: tr.pins, Nonce: start[:32],
		UserData: room.Bind("start", tr.profile, start[:32], start[32:64])}
	if _, issue, err := tr.authorize(start[32:], want, s.check); err != nil || issue {
		t.Fatalf("alternate profile control: issue=%t, error=%v", issue, err)
	}
	for _, i := range []int{0, 1, 2, 6} {
		bad := tr
		bad.other = maps.Clone(tr.other)
		bad.other[i] = change(bad.other[i])
		s.doc.PCRs[i] = bad.other[i]
		doc, err := s.attest(want.Nonce, want.UserData)
		if err != nil {
			t.Fatal(err)
		}
		if _, issue, err := bad.authorize(slices.Concat(start[32:64], doc), want, s.check); err == nil || issue {
			t.Fatalf("invalid alternate profile with matching document for PCR%d", i)
		}
		s.doc.PCRs[i] = tr.other[i]
	}
	tr.other[6][0] ^= 1
	if _, issue, err := tr.authorize(start[32:], want, s.check); !errors.Is(err, evidence.ErrPCR) || issue {
		t.Fatalf("PCR6 mismatch alone: issue=%t, error=%v", issue, err)
	}
}

type relay struct {
	net.Conn
	fault  string
	writes int
}

func (r *relay) Write(frame []byte) (int, error) {
	r.writes++
	switch {
	case r.writes == 2 && (r.fault == "lost-envelope" || r.fault == "lost-proof"),
		r.writes == 3 && r.fault == "lost-receipt":
		return 0, io.ErrClosedPipe
	case r.writes == 2 && r.fault == "bad-proof", r.writes == 3 && r.fault == "bad-receipt":
		frame = change(frame)
	}
	return r.Conn.Write(frame)
}

func TestSandboxQEMU(t *testing.T) {
	elf := os.Getenv("ATTESTED_ELF")
	if elf == "" {
		t.Skip("set ATTESTED_ELF to the attested-session kernel")
	}
	qemu := os.Getenv("QEMU")
	if qemu == "" {
		qemu = "qemu-system-aarch64"
	}
	profile, err := trust.Profile(elf)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, fault, rejection string
		released, proof        bool
	}{
		{"enroll", "", "", false, false},
		{"issue", "", "", true, true},
		{"key", "", "", false, false},
		{"nonce", "", "", false, false},
		{"signature", "", "", false, false},
		{"replay", "", "", false, false},
		{"image", "", "", false, false},
		{"proof", "", "", true, true},
		{"receipt", "", "", true, true},
		{"issue", "changed-profile", "start: attestation binding mismatch", false, false},
		{"issue", "changed-image", "start: PCR mismatch", false, false},
		{"image", "changed-device", "start: PCR mismatch", false, false},
		{"issue", "lost-envelope", io.ErrClosedPipe.Error(), true, false},
		{"issue", "lost-proof", "proof message: EOF", true, false},
		{"issue", "bad-proof", "incorrect guest proof", true, false},
		{"issue", "lost-receipt", "receipt message: EOF", true, true},
		{"issue", "bad-receipt", "receipt: invalid Nitro signature", true, true},
		{"issue", "changed-binding", "receipt: attestation binding mismatch", true, true},
		{"issue", "changed-module", "different or reordered receipt", true, true},
		{"issue", "earlier-exit", "different or reordered receipt", true, true},
		{"issue", "extra-PCR", "different or reordered receipt", true, true},
		{"enroll", "lost-receipt", "receipt message: EOF", false, false},
	} {
		t.Run(strings.TrimSuffix(tc.name+"-"+tc.fault, "-"), func(t *testing.T) {
			s := newSandbox()
			tr := trial{name: tc.name, profile: profile, pins: maps.Clone(s.doc.PCRs)}
			switch tc.name {
			case "enroll":
				delete(tr.pins, 5)

			case "replay":
				tr.replay = s.start(t, tr)
			case "image":
				tr.other = trust.Pins{2: tr.pins[2]}
				for _, i := range []int{0, 1, 6} {
					tr.other[i] = change(tr.pins[i])
					s.doc.PCRs[i] = tr.other[i]
				}
			}
			switch tc.fault {
			case "changed-profile":
				tr.profile.Bytes++
			case "changed-image":
				s.doc.PCRs[0] = change(tr.pins[0])
			case "changed-device":
				s.doc.PCRs[5] = change(tr.pins[5])
			}
			calls := 0
			attest := func(nonce, binding []byte) ([]byte, error) {
				calls++
				if calls == 2 {
					switch tc.fault {
					case "changed-binding":
						binding = change(binding)
					case "changed-module":
						s.doc.ModuleID = "other"
					case "earlier-exit":
						s.doc.Timestamp--
					case "extra-PCR":
						s.doc.PCRs[7] = bytes.Repeat([]byte{9}, 48)
					}
				}
				return s.attest(nonce, binding)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
			defer cancel()
			client, server := net.Pipe()
			deadline, _ := ctx.Deadline()
			client.SetDeadline(deadline)
			server.SetDeadline(deadline)
			c, r := &relay{Conn: client}, &relay{Conn: server, fault: tc.fault}
			if tc.fault == "lost-envelope" {
				c.fault, r.fault = tc.fault, ""
			}
			done := make(chan error, 1)
			go func() {
				defer server.Close()
				done <- room.Serve(ctx, r, qemu, elf, attest)
			}()
			var o observation
			var refused []string
			err := tr.run(c, &o, func(raw []byte, want evidence.Policy) (*evidence.Document, error) {
				doc, err := s.check(raw, want)
				if err != nil {
					refused = append(refused, err.Error())
				}
				return doc, err
			})
			client.Close()
			serveErr := <-done
			success := tc.rejection == ""
			if o.released != tc.released || o.proofOK != tc.proof || o.complete != success ||
				(success && (err != nil || serveErr != nil)) ||
				(!success && (err == nil || err.Error() != tc.rejection)) {
				t.Fatalf("released=%t proof=%t complete=%t verifier=%v server=%v", o.released, o.proofOK, o.complete, err, serveErr)
			}
			if success && (calls != 2 || len(o.start) <= 64 || len(o.exit) == 0 ||
				!maps.EqualFunc(o.devices, trust.Pins{5: s.doc.PCRs[5], 6: s.doc.PCRs[6]}, bytes.Equal)) {
				t.Fatal("incomplete evidence or device measurements")
			}
			if success {
				if o.envelope == nil || o.proof == nil || (len(o.envelope) == 80) != tc.released || (len(o.proof) == 32) != tc.proof {
					t.Fatal("missing recorded exchange")
				}
				nonce := o.start[:32]
				start := room.Bind("start", tr.profile, nonce, o.start[32:64])
				hash := room.Bind("envelope", start, o.start[64:])
				userData := room.Bind("exit", hash, o.envelope, o.proof)
				if _, err := s.check(o.exit, evidence.Policy{Kind: "sandbox", Nonce: nonce, UserData: userData, PCRs: s.doc.PCRs}); err != nil {
					t.Fatalf("recheck saved exit binding: %v", err)
				}
			}
			controls := map[string]string{"key": "attestation binding mismatch", "nonce": "attestation binding mismatch", "replay": "attestation binding mismatch",
				"signature": "invalid Nitro signature", "image": "PCR mismatch", "proof": "attestation binding mismatch", "receipt": "invalid Nitro signature"}
			if success && strings.Join(refused, ",") != controls[tc.name] {
				t.Fatalf("unexpected control rejections: %v", refused)
			}
		})
	}
}

func TestSpecificRefusal(t *testing.T) {
	for _, name := range []string{"replay", "image", "signature", "key", "proof", "nonce", "receipt"} {
		tr := trial{name: name}
		for _, err := range []error{nil, errors.New("attestation outside freshness window"), errors.New(tr.refusal().Error()), evidence.ErrSignature, evidence.ErrBinding, evidence.ErrPCR} {
			got := tr.rejected(nil, evidence.Policy{}, func([]byte, evidence.Policy) (*evidence.Document, error) { return nil, err })
			if (got == nil) != (err == tr.refusal()) {
				t.Fatalf("case %s with %v: %v", name, err, got)
			}
		}
	}
}
