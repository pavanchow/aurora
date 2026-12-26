package evidence

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"math"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
)

func (f fixture) reject(t *testing.T, raw []byte, want Policy, reason string) {
	t.Helper()
	doc, err := verify(raw, want, f.pin)
	if doc != nil || err == nil || (reason != "" && err.Error() != reason) {
		t.Fatalf("expected rejection %q, got document=%v error=%v", reason, doc != nil, err)
	}
}

func TestVerifySignedDocuments(t *testing.T) {
	f := newFixture(t)
	for _, kind := range []string{"sandbox", "tpm"} {
		t.Run(kind, func(t *testing.T) {
			claims := f.claims(kind)
			policy := f.policy(kind)
			count := 3
			if kind == "tpm" {
				count = 24
				registers := claims["nitrotpm_pcrs"].(map[int][]byte)
				for i := range count {
					if registers[i] == nil {
						registers[i] = make([]byte, 48)
					}
				}
			}
			payload := encode(t, claims)
			if kind == "tpm" {
				payload[0] = 0xbf
				payload = append(payload, 0xff)
				policy.PCRs[12] = make([]byte, 48)
			}
			raw := f.sign(t, payload)
			for _, input := range [][]byte{raw, append([]byte{0xd2}, raw...)} {
				doc, err := verify(input, policy, f.pin)
				if err != nil {
					t.Fatal(err)
				}
				if doc.ModuleID != "fixture-module" || doc.Timestamp != 1700000000000 || len(doc.PCRs) != count {
					t.Fatal("incorrect verified claims")
				}
				for i, expected := range policy.PCRs {
					if !bytes.Equal(doc.PCRs[i], expected) {
						t.Fatal("incorrect verified PCR")
					}
				}
				if doc, err := Verify(input, policy); doc != nil || err == nil || err.Error() != "untrusted Nitro root" {
					t.Fatalf("production root check returned %v", err)
				}
			}
		})
	}
	t.Run("default-clock", func(t *testing.T) {
		p := f.policy("tpm")
		p.Now = time.Time{}
		f.reject(t, f.sign(t, encode(t, f.claims("tpm"))), p, "attestation outside freshness window")
	})
}

func TestRequiredPolicy(t *testing.T) {
	f := newFixture(t)
	for _, test := range []struct {
		name, kind string
		change     func(*Policy)
	}{
		{"unknown-kind", "sandbox", func(p *Policy) { p.Kind = "unknown" }},
		{"no-nonce", "sandbox", func(p *Policy) { p.Nonce = nil }},
		{"no-transcript", "tpm", func(p *Policy) { p.UserData = nil }},
		{"long-nonce", "tpm", func(p *Policy) { p.Nonce = make([]byte, 513) }},
		{"long-transcript", "sandbox", func(p *Policy) { p.UserData = make([]byte, 513) }},
		{"empty-policy", "sandbox", func(p *Policy) { p.PCRs = nil }},
		{"only-device", "sandbox", func(p *Policy) { p.PCRs = map[int][]byte{5: bytes.Repeat([]byte{5}, 48)} }},
		{"zero-PCR0", "sandbox", func(p *Policy) { p.PCRs[0] = make([]byte, 48) }},
		{"no-PCR4", "tpm", func(p *Policy) { delete(p.PCRs, 4) }},
		{"no-PCR7", "tpm", func(p *Policy) { delete(p.PCRs, 7) }},
		{"zero-PCR4", "tpm", func(p *Policy) { p.PCRs[4] = make([]byte, 48) }},
		{"zero-PCR7", "tpm", func(p *Policy) { p.PCRs[7] = make([]byte, 48) }},
		{"negative-index", "tpm", func(p *Policy) { p.PCRs[-1] = make([]byte, 48) }},
		{"index-too-high", "sandbox", func(p *Policy) { p.PCRs[32] = make([]byte, 48) }},
		{"short-value", "tpm", func(p *Policy) { p.PCRs[7] = make([]byte, 32) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			p := f.policy(test.kind)
			test.change(&p)
			raw := f.sign(t, encode(t, f.claims(test.kind)))
			if doc, err := verify(raw, p, f.pin); doc != nil || err == nil {
				t.Fatal("invalid verifier policy accepted")
			}
			if _, err := p.measurementField(); err == nil {
				t.Fatal("invalid policy reached evidence parsing")
			}
		})
	}
}

func TestSignedClaims(t *testing.T) {
	f := newFixture(t)
	for _, test := range []struct {
		name, kind string
		change     func(map[string]any)
	}{
		{"bad-digest", "sandbox", func(m map[string]any) { m["digest"] = "SHA256" }},
		{"wrong-module-type", "sandbox", func(m map[string]any) { m["module_id"] = []byte("module") }},
		{"empty-module", "tpm", func(m map[string]any) { m["module_id"] = "" }},
		{"extra-field", "sandbox", func(m map[string]any) { m["extra"] = true }},
		{"mixed-formats", "tpm", func(m map[string]any) { m["pcrs"] = m["nitrotpm_pcrs"] }},
		{"unexpected-key", "tpm", func(m map[string]any) { m["public_key"] = []byte("key") }},
		{"undefined-key", "sandbox", func(m map[string]any) { m["public_key"] = cbor.RawMessage{0xf7} }},
		{"no-nonce", "tpm", func(m map[string]any) { delete(m, "nonce") }},
		{"null-transcript", "sandbox", func(m map[string]any) { m["user_data"] = nil }},
		{"text-transcript", "tpm", func(m map[string]any) { m["user_data"] = string(m["user_data"].([]byte)) }},
		{"nonce-array", "tpm", func(m map[string]any) { m["nonce"] = bytesToInts(m["nonce"].([]byte)) }},
		{"zero-time", "tpm", func(m map[string]any) { m["timestamp"] = 0 }},
		{"overflow-time", "sandbox", func(m map[string]any) { m["timestamp"] = uint64(math.MaxUint64) }},
		{"stale", "tpm", func(m map[string]any) { m["timestamp"] = f.now.Add(-301 * time.Second).UnixMilli() }},
		{"future", "sandbox", func(m map[string]any) { m["timestamp"] = f.now.Add(31 * time.Second).UnixMilli() }},
		{"debug-zero", "sandbox", func(m map[string]any) { m["pcrs"].(map[int][]byte)[0] = make([]byte, 48) }},
		{"no-device", "sandbox", func(m map[string]any) { delete(m["pcrs"].(map[int][]byte), 5) }},
		{"zero-image", "sandbox", func(m map[string]any) { m["pcrs"].(map[int][]byte)[6] = make([]byte, 48) }},
		{"missing-PCR4", "tpm", func(m map[string]any) { delete(m["nitrotpm_pcrs"].(map[int][]byte), 4) }},
		{"wrong-length", "tpm", func(m map[string]any) { m["nitrotpm_pcrs"].(map[int][]byte)[12] = make([]byte, 32) }},
		{"wrong-index", "sandbox", func(m map[string]any) { m["pcrs"].(map[int][]byte)[32] = make([]byte, 48) }},
		{"negative-index", "sandbox", func(m map[string]any) { m["pcrs"].(map[int][]byte)[-1] = make([]byte, 48) }},
		{"text-index", "tpm", func(m map[string]any) { m["nitrotpm_pcrs"] = map[string][]byte{"4": make([]byte, 48)} }},
		{"tagged-field", "tpm", func(m map[string]any) { m["nonce"] = cbor.Tag{Number: 42, Content: m["nonce"]} }},
	} {
		t.Run(test.name, func(t *testing.T) {
			m := f.claims(test.kind)
			test.change(m)
			f.reject(t, f.sign(t, encode(t, m)), f.policy(test.kind), "")
		})
	}
}

func bytesToInts(data []byte) []int {
	out := make([]int, len(data))
	for i, b := range data {
		out[i] = int(b)
	}
	return out
}

func TestVerifierBindings(t *testing.T) {
	f := newFixture(t)
	sandbox := f.sign(t, encode(t, f.claims("sandbox")))
	tpm := f.sign(t, encode(t, f.claims("tpm")))
	for _, test := range []struct {
		name, kind, reason string
		raw                []byte
		change             func(*Policy)
	}{
		{"nonce", "tpm", "attestation binding mismatch", tpm, func(p *Policy) { p.Nonce[0] ^= 1 }},
		{"transcript", "sandbox", "attestation binding mismatch", sandbox, func(p *Policy) { p.UserData[0] ^= 1 }},
		{"PCR0", "sandbox", "PCR mismatch", sandbox, func(p *Policy) { p.PCRs[0][0] ^= 1 }},
		{"PCR4", "tpm", "PCR mismatch", tpm, func(p *Policy) { p.PCRs[4][0] ^= 1 }},
		{"PCR7", "tpm", "PCR mismatch", tpm, func(p *Policy) { p.PCRs[7][0] ^= 1 }},
		{"additional-PCR", "tpm", "PCR mismatch", tpm, func(p *Policy) { p.PCRs[12] = bytes.Repeat([]byte{1}, 48) }},
		{"missing-PCR", "sandbox", "PCR mismatch", sandbox, func(p *Policy) { p.PCRs[3] = make([]byte, 48) }},
		{"sandbox-as-tpm", "tpm", "missing PCRs or wrong evidence kind", sandbox, nil},
		{"tpm-as-sandbox", "sandbox", "missing PCRs or wrong evidence kind", tpm, nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			p := f.policy(test.kind)
			if test.change != nil {
				test.change(&p)
			}
			f.reject(t, test.raw, p, test.reason)
		})
	}
}

func TestCertificatePath(t *testing.T) {
	f := newFixture(t)
	other := newFixture(t)
	for _, test := range []struct {
		name   string
		change func(map[string]any)
	}{
		{"empty", func(m map[string]any) { m["cabundle"] = [][]byte{} }},
		{"malformed", func(m map[string]any) { m["certificate"] = []byte{0x30, 0} }},
		{"oversized", func(m map[string]any) { m["certificate"] = make([]byte, 1025) }},
		{"non-ca", func(m map[string]any) { m["cabundle"] = [][]byte{f.root.cert.Raw, f.leaf.cert.Raw} }},
		{"untrusted", func(m map[string]any) { m["cabundle"] = [][]byte{other.root.cert.Raw, f.intermediate.cert.Raw} }},
		{"unrelated", func(m map[string]any) { m["cabundle"] = [][]byte{f.root.cert.Raw, other.intermediate.cert.Raw} }},
		{"truncated", func(m map[string]any) { m["cabundle"] = [][]byte{f.root.cert.Raw} }},
		{"duplicate", func(m map[string]any) {
			m["cabundle"] = [][]byte{f.root.cert.Raw, f.intermediate.cert.Raw, f.intermediate.cert.Raw}
		}},
		{"wrong-order", func(m map[string]any) { m["cabundle"] = [][]byte{f.intermediate.cert.Raw, f.root.cert.Raw} }},
		{"ca-leaf", func(m map[string]any) { m["certificate"] = f.intermediate.cert.Raw }},
		{"foreign-leaf", func(m map[string]any) { m["certificate"] = other.leaf.cert.Raw }},
	} {
		t.Run(test.name, func(t *testing.T) {
			m := f.claims("sandbox")
			test.change(m)
			f.reject(t, f.sign(t, encode(t, m)), f.policy("sandbox"), "")
		})
	}
	for _, test := range []struct {
		name   string
		change func(*x509.Certificate)
	}{
		{"expired", func(c *x509.Certificate) { c.NotAfter = f.now.Add(-time.Second) }},
		{"not-yet-valid", func(c *x509.Certificate) { c.NotBefore = f.now.Add(time.Second) }},
		{"no-signature-usage", func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageKeyAgreement }},
		{"no-basic-constraints", func(c *x509.Certificate) { c.BasicConstraintsValid = false }},
	} {
		t.Run(test.name, func(t *testing.T) {
			x := f
			x.leaf = issue(t, "leaf", f.now, &f.intermediate, false, test.change)
			x.reject(t, x.sign(t, encode(t, x.claims("tpm"))), x.policy("tpm"), "invalid Nitro signing certificate")
		})
	}
	t.Run("expired-at-verification", func(t *testing.T) {
		x := f
		x.leaf = issue(t, "leaf", f.now, &f.intermediate, false, func(c *x509.Certificate) { c.NotAfter = f.now.Add(time.Second) })
		p := x.policy("tpm")
		p.Now = p.Now.Add(2 * time.Second)
		x.reject(t, x.sign(t, encode(t, x.claims("tpm"))), p, "invalid Nitro certificate path")
	})
	t.Run("expired-intermediate", func(t *testing.T) {
		x := f
		x.intermediate = issue(t, "expired", f.now, &f.root, true, func(c *x509.Certificate) { c.NotAfter = f.now.Add(-time.Second) })
		x.leaf = issue(t, "leaf", f.now, &x.intermediate, false, nil)
		x.reject(t, x.sign(t, encode(t, x.claims("tpm"))), x.policy("tpm"), "invalid Nitro CA certificate")
	})
	t.Run("wrong-curve", func(t *testing.T) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		der, err := x509.CreateCertificate(rand.Reader, f.leaf.cert, f.intermediate.cert, &key.PublicKey, f.intermediate.key)
		if err != nil {
			t.Fatal(err)
		}
		m := f.claims("sandbox")
		m["certificate"] = der
		f.reject(t, f.sign(t, encode(t, m)), f.policy("sandbox"), "expected P-384 signing key")
	})
	t.Run("reversed-intermediates", func(t *testing.T) {
		x := f
		ca := issue(t, "nested", f.now, &f.intermediate, true, nil)
		x.leaf = issue(t, "leaf", f.now, &ca, false, nil)
		m := x.claims("sandbox")
		m["cabundle"] = [][]byte{f.root.cert.Raw, ca.cert.Raw, f.intermediate.cert.Raw}
		x.reject(t, x.sign(t, encode(t, m)), x.policy("sandbox"), "unordered Nitro certificate path")
	})
}

func TestCOSEAndCBOR(t *testing.T) {
	f := newFixture(t)
	p := f.policy("sandbox")
	payload := encode(t, f.claims("sandbox"))
	raw := f.sign(t, payload)
	t.Run("signature", func(t *testing.T) {
		bad := bytes.Clone(raw)
		bad[len(bad)-1] ^= 1
		f.reject(t, bad, p, "invalid Nitro signature")
	})
	t.Run("altered-signed-field", func(t *testing.T) {
		bad := bytes.Replace(raw, []byte("fixture-module"), []byte("fixture-modulE"), 1)
		f.reject(t, bad, p, "invalid Nitro signature")
	})
	t.Run("every-truncated-prefix", func(t *testing.T) {
		for n := range len(raw) {
			f.reject(t, raw[:n], p, "")
		}
	})
	t.Run("duplicate-claim", func(t *testing.T) {
		bad := bytes.Clone(payload)
		bad[0]++
		bad = append(bad, encode(t, "nonce")...)
		bad = append(bad, encode(t, p.Nonce)...)
		f.reject(t, f.sign(t, bad), p, "malformed attestation payload")
	})
	t.Run("duplicate-PCR", func(t *testing.T) {
		m := f.claims("sandbox")
		bad := encode(t, m["pcrs"])
		bad[0]++
		bad = append(bad, 0)
		bad = append(bad, encode(t, p.PCRs[0])...)
		m["pcrs"] = cbor.RawMessage(bad)
		f.reject(t, f.sign(t, encode(t, m)), p, "malformed attestation payload")
	})
	for name, input := range map[string][]byte{
		"oversized":        make([]byte, 16*1024+1),
		"wrong-tag":        append([]byte{0xd1}, raw...),
		"nested-tag":       append([]byte{0xd2, 0xd2}, raw...),
		"trailing":         append(bytes.Clone(raw), 0),
		"trailing-payload": f.sign(t, append(bytes.Clone(payload), 0)),
		"wrong-alg":        bytes.Replace(raw, []byte{0x44, 0xa1, 1, 0x38, 0x22}, []byte{0x43, 0xa1, 1, 0x26}, 1),
		"unprotected":      bytes.Replace(raw, []byte{0x38, 0x22, 0xa0}, []byte{0x38, 0x22, 0xa1, 4, 0x41, 0x10}, 1),
		"detached":         encode(t, []any{[]byte{0xa1, 1, 0x38, 0x22}, map[int]int{}, nil, make([]byte, 96)}),
	} {
		t.Run(name, func(t *testing.T) { f.reject(t, input, p, "") })
	}
}
