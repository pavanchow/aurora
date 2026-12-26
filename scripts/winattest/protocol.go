package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"aurora.local/winattest/guest"
	"github.com/google/go-attestation/attest"
)

const protocol = "AURORA-WIN-1"
const floor = 7
const workload = "attested-session/1 X25519 HKDF-SHA256 ChaCha20Poly1305 token32 HMAC-SHA256 shutdown"

type plan struct {
	Version                              string
	Sequence                             uint64
	Issuer, Collector, Runtime, Workload string
	Boot                                 baseline
	Guest                                guest.Profile
}

type approval struct {
	Plan      plan
	Signature []byte
}

type request struct {
	Nonce  []byte
	Launch *approval
}

type evidence struct {
	Boot  bootEvidence
	Proof []byte
	Quote attest.Quote
}

type proceed struct {
	Nonce, Signature []byte
}

type session struct {
	Public []byte
	Quote  attest.Quote
}

type envelope struct{ Ciphertext []byte }
type receipt struct {
	Proof    []byte
	Shutdown bool
}

func random32() []byte {
	b := make([]byte, 32)
	rand.Read(b)
	return b
}

func digest(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}

func encode(x any) []byte {
	b, err := json.Marshal(x)
	if err != nil {
		panic(err)
	}
	return b
}

func decode(b []byte, dst any) error {
	if json.Unmarshal(b, dst) != nil || !bytes.Equal(encode(dst), b) {
		return errors.New("invalid or noncanonical frame")
	}
	return nil
}

func binding(label string, data ...any) []byte {
	h := sha256.New()
	h.Write([]byte(protocol + "\x00" + label + "\x00"))
	h.Write(encode(data))
	return h.Sum(nil)
}

func proof(key, data []byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write(data)
	return h.Sum(nil)
}

func (a *approval) verify(key ed25519.PublicKey) error {
	if a == nil || len(key) != ed25519.PublicKeySize || a.Plan.Version != protocol || a.Plan.Sequence < floor ||
		a.Plan.Issuer != digest(key) || a.Plan.Workload != workload ||
		!ed25519.Verify(key, binding("approve", a.Plan), a.Signature) {
		return errApproval
	}
	return nil
}

func runtimeDigest(dir string) (string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", err
	}
	var rows [][2]string
	hasQEMU := false
	for _, e := range entries {
		name := e.Name()
		if name == "qemu-system-aarch64.exe" {
			hasQEMU = true
		} else if !strings.HasSuffix(strings.ToLower(name), ".dll") {
			return "", errors.New("unexpected runtime file")
		}
		fi, err := e.Info()
		if err != nil || !fi.Mode().IsRegular() {
			return "", errors.New("invalid runtime entry")
		}
		hash, err := fileDigest(filepath.Join(dir, name))
		if err != nil {
			return "", err
		}
		rows = append(rows, [2]string{name, hash})
	}
	if !hasQEMU || len(rows) < 2 {
		return "", errors.New("missing emulator or libraries")
	}
	return digest(encode(rows)), nil
}

func fileDigest(name string) (string, error) {
	f, err := os.Open(name)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err = io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func describe(sequence uint64, pub ed25519.PublicKey, boot baseline, collector string) (plan, []byte, error) {
	p := plan{Version: protocol, Sequence: sequence, Issuer: digest(pub), Boot: boot, Workload: workload}
	var err error
	if p.Collector, err = fileDigest(collector); err != nil {
		return p, nil, err
	}
	if p.Runtime, err = runtimeDigest("runtime"); err != nil {
		return p, nil, err
	}
	image, err := os.ReadFile("guest.elf")
	if err != nil {
		return p, nil, err
	}
	p.Guest, err = guest.Inspect(image)
	return p, image, err
}

var errApproval = errors.New("unapproved launch plan")
var errResume = errors.New("no fresh resume grant")

type refusal struct{ Refusal string }

const maxFrame = 2 << 20

type wire struct {
	ctx    context.Context
	reader *bufio.Scanner
	writer io.Writer
}

func connect(ctx context.Context, r io.Reader, w io.Writer) *wire {
	s := bufio.NewScanner(r)
	s.Buffer(nil, maxFrame)
	return &wire{ctx, s, w}
}

func (w *wire) send(x any) error {
	frame := encode(x)
	if len(frame) >= maxFrame {
		return errors.New("frame limit")
	}
	_, err := w.writer.Write(append(frame, '\n'))
	return err
}

func (w *wire) receive(dst any) error {
	ready := make(chan bool, 1)
	go func() { ready <- w.reader.Scan() }()
	select {
	case ok := <-ready:
		if !ok {
			return fmt.Errorf("missing or oversized %T", dst)
		}
		frame := w.reader.Bytes()
		switch string(frame) {
		case string(encode(refusal{"approval"})):
			return errApproval
		case string(encode(refusal{"resume"})):
			return errResume
		}
		return decode(frame, dst)
	case <-w.ctx.Done():
		return w.ctx.Err()
	}
}
