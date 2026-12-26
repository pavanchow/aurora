package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/go-attestation/attest"
)

func testApproval(key ed25519.PrivateKey, seq uint64) approval {
	p := plan{Version: protocol, Issuer: digest(key.Public().(ed25519.PublicKey)), Sequence: seq, Workload: workload}
	return approval{Plan: p, Signature: ed25519.Sign(key, binding("approve", p))}
}

func TestApproval(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	a := testApproval(key, floor)
	if err = a.verify(pub); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*plan){
		func(p *plan) { p.Collector = "other" }, func(p *plan) { p.Runtime = "other" },
		func(p *plan) { p.Boot.EK = "other" }, func(p *plan) { p.Boot.PCRs = "other" },
		func(p *plan) { p.Boot.BootManager = "other" }, func(p *plan) { p.Sequence++ },
		func(p *plan) { p.Guest.Kernel = "other" }, func(p *plan) { p.Guest.Loads = "other" },
		func(p *plan) { p.Guest.Config = "other" }, func(p *plan) { p.Guest.Bytes++ },
		func(p *plan) { p.Workload = "other" },
	} {
		b := a
		change(&b.Plan)
		if b.verify(pub) == nil {
			t.Fatal("accepted changed plan")
		}
	}
	old := testApproval(key, floor-1)
	if old.verify(pub) == nil || a.verify(random32()) == nil {
		t.Fatal("accepted rollback or wrong issuer")
	}
}

func TestRuntime(t *testing.T) {
	dir := t.TempDir()
	put := func(name, content string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	put("qemu-system-aarch64.exe", "emulator")
	if _, err := runtimeDigest(dir); err == nil {
		t.Fatal("missing DLLs")
	}
	put("test.dll", "approved")
	original, err := runtimeDigest(dir)
	if err != nil {
		t.Fatal(err)
	}
	put("test.dll", "changed")
	if h, err := runtimeDigest(dir); err != nil || h == original {
		t.Fatal("library not covered")
	}
	put("README", "extra")
	if _, err := runtimeDigest(dir); err == nil {
		t.Fatal("unexpected file allowed")
	}
}

func TestBoundedWire(t *testing.T) {
	one := encode(request{Nonce: random32()})
	cases := [][]byte{[]byte("{}"), []byte("null"), []byte("{\"Launch\":null,\"Nonce\":null}"),
		[]byte("{\"Nonce\":null,\"Launch\":null,\"Launch\":null}"),
		[]byte("{\"Nonce\":null,\"Launch\":null,\"new\":0}"), bytes.Repeat([]byte{'x'}, maxFrame)}
	for _, bad := range cases {
		if connect(t.Context(), bytes.NewReader(bad), nil).receive(&request{}) == nil {
			t.Fatal("invalid frame accepted")
		}
	}
	if err := connect(t.Context(), bytes.NewReader(one), nil).receive(&request{}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	if connect(ctx, r, nil).receive(&request{}) == nil {
		t.Fatal("canceled read succeeded")
	}
}

func TestQuoteProfile(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ak := &attest.AKPublic{Public: &priv.PublicKey, Hash: crypto.SHA256}
	var pcrs []attest.PCR
	var concatenated []byte
	for _, index := range []int{0, 2, 4, 7} {
		d := random32()
		pcrs = append(pcrs, attest.PCR{Index: index, Digest: d, DigestAlg: crypto.SHA256})
		concatenated = append(concatenated, d...)
	}
	qualifying := random32()
	tpms := append([]byte{255, 84, 67, 71, 128, 24, 0, 34, 0, 11}, random32()...)
	tpms = append(append(tpms, 0, 32), qualifying...)
	tpms = append(tpms, make([]byte, 25)...)
	tpms = append(tpms, 0, 0, 0, 1, 0, 11, 3, 149, 0, 0, 0, 32)
	composite := sha256.Sum256(concatenated)
	tpms = append(tpms, composite[:]...)
	sign := func(msg []byte) attest.Quote {
		h := sha256.Sum256(msg)
		sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, h[:])
		if err != nil {
			t.Fatal(err)
		}
		return attest.Quote{Quote: msg, Signature: append([]byte{0, 20, 0, 11, 1, 0}, sig...)}
	}
	q := sign(tpms)
	if err := verifyQuote(ak, q, pcrs, qualifying); err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{0, 5, 9, 43, 45, 104, 106, 107, 108, 112, 113} {
		other := bytes.Clone(tpms)
		other[n] ^= 1
		if verifyQuote(ak, sign(other), pcrs, qualifying) == nil {
			t.Fatalf("accepted altered field %d", n)
		}
	}
	if verifyQuote(ak, sign(append(tpms, 0)), pcrs, qualifying) == nil || verifyQuote(ak, q, pcrs, random32()) == nil {
		t.Fatal("accepted suffix or replay")
	}
	for _, alt := range [][]attest.PCR{pcrs[:3], {pcrs[0], pcrs[0], pcrs[2], pcrs[3]}, {pcrs[1], pcrs[0], pcrs[2], pcrs[3]}} {
		if verifyQuote(ak, q, alt, qualifying) == nil {
			t.Fatal("accepted wrong PCRs")
		}
	}
	q.Signature[3] ^= 1
	if verifyQuote(ak, q, pcrs, qualifying) == nil {
		t.Fatal("accepted alternate signature scheme")
	}
}

func TestHPKE(t *testing.T) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	recipient, err := hpke.NewDHKEMPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	info, token := random32(), random32()
	box, err := seal(priv.PublicKey().Bytes(), info, token)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := hpke.Open(recipient, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), info, box.Ciphertext)
	if err != nil || !bytes.Equal(plain, token) {
		t.Fatal("wrong token")
	}
	if _, err := hpke.Open(recipient, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), random32(), box.Ciphertext); err == nil {
		t.Fatal("accepted wrong context")
	}
	if _, err := seal(make([]byte, 32), info, token); err == nil {
		t.Fatal("invalid guest public key")
	}
}
