package main

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"os"
	"strings"

	"github.com/foxboron/go-uefi/authenticode"
	"github.com/google/go-attestation/attest"
	"github.com/google/go-tpm/legacy/tpm2"
)

var indices = []int{0, 2, 4, 7}

type identity struct {
	EK []byte
	AK attest.AttestationParameters
}

type bootEvidence struct {
	PCRs []attest.PCR
	Log  []byte
}

type baseline struct {
	EK, PCRs, BootManager string
}

func decodeBinding(raw []byte) (attest.AttestationParameters, error) {
	var a attest.AttestationParameters
	for _, field := range []*[]byte{&a.Public, &a.CreateData, &a.CreateAttestation} {
		if len(raw) < 2 {
			return a, errors.New("short TPM2B")
		}
		n := int(binary.BigEndian.Uint16(raw))
		if n == 0 || n > len(raw)-2 {
			return a, errors.New("invalid TPM2B")
		}
		*field, raw = raw[2:2+n], raw[2+n:]
	}
	a.CreateSignature = raw
	if !rsaSignature(raw) {
		return a, errors.New("unexpected AK creation scheme")
	}
	return a, nil
}

func rsaSignature(s []byte) bool {
	return len(s) == 262 && bytes.Equal(s[:6], []byte{0, 0x14, 0, 0xb, 1, 0})
}

func stmSAN(c *x509.Certificate) bool {
	if len(c.UnhandledCriticalExtensions) != 1 || c.UnhandledCriticalExtensions[0].String() != "2.5.29.17" {
		return false
	}
	for _, ext := range c.Extensions {
		if ext.Id.String() != "2.5.29.17" || !ext.Critical {
			continue
		}
		var names []asn1.RawValue
		if tail, err := asn1.Unmarshal(ext.Value, &names); err != nil || len(tail) != 0 || len(names) != 1 ||
			names[0].Class != 2 || names[0].Tag != 4 || !names[0].IsCompound {
			return false
		}
		var rdns pkix.RDNSequence
		if tail, err := asn1.Unmarshal(names[0].Bytes, &rdns); err != nil || len(tail) != 0 || len(rdns) != 3 {
			return false
		}
		for i, oid := range []string{"2.23.133.2.1", "2.23.133.2.2", "2.23.133.2.3"} {
			if len(rdns[i]) != 1 || rdns[i][0].Type.String() != oid {
				return false
			}
			v, ok := rdns[i][0].Value.(string)
			if !ok || v == "" || (i == 0 && v != "id:53544D20") {
				return false
			}
		}
		return true
	}
	return false
}

func pinnedCert(name, fingerprint string) (*x509.Certificate, error) {
	data, err := os.ReadFile(name)
	if err != nil || digest(data) != fingerprint {
		return nil, errors.New("missing or changed CA file " + name)
	}
	return x509.ParseCertificate(data)
}

func endorsement(der []byte) (*rsa.PublicKey, error) {
	pin, err := os.ReadFile("ek.sha256")
	if err != nil || digest(der) != strings.TrimSpace(string(pin)) {
		return nil, errors.New("device differs from separate EK pin")
	}
	ek, err := x509.ParseCertificate(der)
	if err != nil || ek.IsCA || ek.KeyUsage != x509.KeyUsageKeyEncipherment ||
		len(ek.UnknownExtKeyUsage) != 1 || ek.UnknownExtKeyUsage[0].String() != "2.23.133.8.1" ||
		len(ek.ExtKeyUsage) != 0 || !stmSAN(ek) {
		return nil, errors.New("unexpected STM EK profile")
	}
	key, ok := ek.PublicKey.(*rsa.PublicKey)
	if !ok || key.N.BitLen() != 2048 || key.E != 65537 {
		return nil, errors.New("expected RSA EK")
	}
	// Go leaves a critical directoryName SAN to the application.
	ek.UnhandledCriticalExtensions = nil
	roots, inter := x509.NewCertPool(), x509.NewCertPool()
	for _, ca := range []struct {
		pool       *x509.CertPool
		name, hash string
	}{
		{roots, "gstpmroot.crt", "f27bf02c6e00c73d915eeb6a6a2f5fbf0c31ae0393149e6b5c31e41b113841c3"},
		{inter, "stmtpmekroot.crt", "f8e37a86b689a20a6cc0c40cc3f81fb130fa9f44ce7ffa60d62590aaf87273a9"},
		{inter, "stmtpmekint05.crt", "870fc181411d24c81e84ec45cd9bcc87b41253342ed688eee6d9139b31b44002"},
	} {
		c, err := pinnedCert(ca.name, ca.hash)
		if err != nil {
			return nil, err
		}
		ca.pool.AddCert(c)
	}
	chains, err := ek.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
	if err != nil || len(chains) != 1 || len(chains[0]) != 4 {
		return nil, errors.New("untrusted EK chain or validity period")
	}
	return key, nil
}

func checkAK(a attest.AttestationParameters) (*attest.AKPublic, error) {
	pub, err := tpm2.DecodePublic(a.Public)
	if err != nil || pub.Type != tpm2.AlgRSA || pub.NameAlg != tpm2.AlgSHA256 || pub.RSAParameters == nil ||
		pub.RSAParameters.KeyBits != 2048 || pub.RSAParameters.Sign == nil ||
		pub.RSAParameters.Sign.Alg != tpm2.AlgRSASSA || pub.RSAParameters.Sign.Hash != tpm2.AlgSHA256 ||
		pub.Attributes&tpm2.FlagSign == 0 || pub.Attributes&tpm2.FlagDecrypt != 0 || !rsaSignature(a.CreateSignature) {
		return nil, errors.New("unexpected attestation key")
	}
	canonical, err := pub.Encode()
	if err != nil || !bytes.Equal(canonical, a.Public) {
		return nil, errors.New("AK public encoding")
	}
	p := attest.ActivationParameters{AK: a}
	if err := p.CheckAKParameters(); err != nil {
		return nil, errors.New("invalid AK creation certificate or attributes")
	}
	return attest.ParseAKPublic(a.Public)
}

func pcrBytes(pcrs []attest.PCR) ([]byte, error) {
	if len(pcrs) != len(indices) {
		return nil, errors.New("need four PCRs")
	}
	var out []byte
	for i, p := range pcrs {
		if p.Index != indices[i] || p.DigestAlg != crypto.SHA256 || len(p.Digest) != 32 {
			return nil, errors.New("wrong PCR bank, size or index")
		}
		out = append(out, p.Digest...)
	}
	return out, nil
}

// Accept one exact PC-client SHA-256 selection, without ignored suffixes or alternative banks.
func verifyQuote(ak *attest.AKPublic, q attest.Quote, pcrs []attest.PCR, challenge []byte) error {
	p, err := pcrBytes(pcrs)
	if err != nil {
		return err
	}
	b := q.Quote
	h := sha256.Sum256(p)
	if len(b) != 145 || !rsaSignature(q.Signature) || len(challenge) != 32 ||
		!bytes.Equal(b[:10], []byte{0xff, 0x54, 0x43, 0x47, 0x80, 0x18, 0, 34, 0, 11}) ||
		!bytes.Equal(b[42:44], []byte{0, 32}) || !bytes.Equal(b[44:76], challenge) ||
		!bytes.Equal(b[101:113], []byte{0, 0, 0, 1, 0, 11, 3, 0x95, 0, 0, 0, 32}) || !bytes.Equal(b[113:], h[:]) {
		return errors.New("quote type, nonce, selection or PCR digest")
	}
	if err := ak.VerifyAll([]attest.Quote{q}, pcrs, challenge); err != nil {
		return errors.New("TPM signature")
	}
	return nil
}

const windowsPCA = "e8e95f0733a55e8bad7be0a1413ee23c51fcea64b3c8fa6a786935fddcc71961"

func signedEFI(data []byte, authority *x509.Certificate) ([]byte, error) {
	if digest(authority.Raw) != windowsPCA {
		return nil, errors.New("unexpected Windows boot authority")
	}
	pe, err := authenticode.Parse(bytes.NewReader(data))
	if err != nil {
		return nil, errors.New("invalid local EFI reference")
	}
	sigs, err := pe.Signatures()
	if err != nil {
		return nil, errors.New("missing EFI signature")
	}
	for _, s := range sigs {
		ac, err := authenticode.ParseAuthenticode(s.Certificate)
		if err != nil {
			continue
		}
		for _, leaf := range ac.Pkcs.Certs {
			if leaf.IsCA || !bytes.Equal(leaf.RawIssuer, authority.RawSubject) || leaf.CheckSignatureFrom(authority) != nil {
				continue
			}
			if valid, err := pe.Verify(leaf); err == nil && valid {
				return pe.Hash(crypto.SHA256), nil
			}
		}
	}
	return nil, errors.New("no EFI image signature under pinned authority")
}

func checkBoot(ek []byte, b bootEvidence) (baseline, int, error) {
	var empty baseline
	p, err := pcrBytes(b.PCRs)
	if err != nil {
		return empty, 0, err
	}
	log, err := attest.ParseEventLog(b.Log)
	if err != nil {
		return empty, 0, errors.New("invalid boot event log")
	}
	events, err := log.Verify(b.PCRs)
	if err != nil {
		return empty, 0, errors.New("event log did not replay to quoted PCRs")
	}
	s, err := attest.ParseSecurebootState(events)
	if err != nil || !s.Enabled || len(s.PlatformKeys) == 0 || len(s.ExchangeKeys) == 0 ||
		len(s.PostSeparatorAuthority) != 1 || len(s.ForbiddenHashes) == 0 {
		return empty, 0, errors.New("missing measured Secure Boot policy")
	}
	ca := &s.PostSeparatorAuthority[0]
	inDB := false
	for _, k := range s.PermittedKeys {
		inDB = inDB || ca.Equal(&k)
	}
	if !inDB {
		return empty, 0, errors.New("authority absent from measured db")
	}
	local, err := os.ReadFile("bootmgfw.efi")
	if err != nil {
		return empty, 0, errors.New("missing independent EFI reference")
	}
	boot, err := signedEFI(local, ca)
	if err != nil {
		return empty, 0, err
	}
	for _, h := range s.ForbiddenHashes {
		if bytes.Equal(boot, h) {
			return empty, 0, errors.New("EFI hash in measured dbx")
		}
	}
	applications := 0
	for _, e := range events {
		if e.Index == 4 && uint32(e.Type) == 0x80000003 {
			if !bytes.Equal(e.Digest, boot) {
				return empty, 0, errors.New("PCR 4 application differs from signed EFI reference")
			}
			applications++
		}
	}
	if applications != 1 {
		return empty, 0, errors.New("expected one measured EFI boot application")
	}
	return baseline{digest(ek), digest(p), digest(local)}, len(events), nil
}
