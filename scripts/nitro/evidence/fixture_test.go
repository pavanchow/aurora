package evidence

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"math/big"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
)

type signer struct {
	key  *ecdsa.PrivateKey
	cert *x509.Certificate
}

func issue(t *testing.T, name string, now time.Time, parent *signer, ca bool, edit func(*x509.Certificate)) signer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		Subject:      pkix.Name{CommonName: name},
		SerialNumber: big.NewInt(int64(len(name))),
		NotBefore:    now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		BasicConstraintsValid: true, IsCA: ca, KeyUsage: x509.KeyUsageDigitalSignature,
	}
	if ca {
		template.KeyUsage = x509.KeyUsageCertSign
	}
	if edit != nil {
		edit(template)
	}
	if parent == nil {
		parent = &signer{key, template}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent.cert, &key.PublicKey, parent.key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return signer{key, cert}
}

type fixture struct {
	now                      time.Time
	root, intermediate, leaf signer
	pin                      string
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	now := time.Unix(1700000000, 0).UTC()
	root := issue(t, "root", now, nil, true, nil)
	intermediate := issue(t, "intermediate", now, &root, true, nil)
	leaf := issue(t, "signer", now, &intermediate, false, nil)
	hash := sha256.Sum256(root.cert.Raw)
	return fixture{now, root, intermediate, leaf, hex.EncodeToString(hash[:])}
}

func (f fixture) policy(kind string) Policy {
	p := Policy{
		Kind: kind, Now: f.now, Nonce: bytes.Repeat([]byte{0xaa}, 32),
		UserData: []byte("independent transcript binding"),
		PCRs:     map[int][]byte{0: bytes.Repeat([]byte{1}, 48)},
	}
	if kind == "tpm" {
		p.PCRs = map[int][]byte{4: bytes.Repeat([]byte{4}, 48), 7: bytes.Repeat([]byte{7}, 48)}
	}
	return p
}

func (f fixture) claims(kind string) map[string]any {
	m := map[string]any{
		"module_id": "fixture-module", "digest": "SHA384", "timestamp": uint64(f.now.UnixMilli()),
		"certificate": f.leaf.cert.Raw, "cabundle": [][]byte{f.root.cert.Raw, f.intermediate.cert.Raw},
		"nonce": bytes.Repeat([]byte{0xaa}, 32), "user_data": []byte("independent transcript binding"),
	}
	if kind == "sandbox" {
		m["public_key"] = nil
		m["pcrs"] = map[int][]byte{
			0: bytes.Repeat([]byte{1}, 48), 5: bytes.Repeat([]byte{5}, 48), 6: bytes.Repeat([]byte{6}, 48),
		}
	} else {
		m["nitrotpm_pcrs"] = map[int][]byte{
			4: bytes.Repeat([]byte{4}, 48), 7: bytes.Repeat([]byte{7}, 48), 12: make([]byte, 48),
		}
	}
	return m
}

func encode(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := cbor.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func (f fixture) sign(t *testing.T, payload []byte) []byte {
	t.Helper()
	// Build the RFC 9052 Sig_structure independently of the verifier's COSE library.
	protected := []byte{0xa1, 0x01, 0x38, 0x22}
	digest := sha512.Sum384(encode(t, []any{"Signature1", protected, []byte{}, payload}))
	r, s, err := ecdsa.Sign(rand.Reader, f.leaf.key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 96)
	r.FillBytes(sig[:48])
	s.FillBytes(sig[48:])
	return encode(t, []any{protected, map[int]any{}, payload, sig})
}
