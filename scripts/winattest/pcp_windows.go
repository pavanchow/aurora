package main

import (
	"crypto/rsa"
	"encoding/binary"
	"errors"
	"fmt"
	"unsafe"

	"github.com/google/go-attestation/attest"
	"github.com/google/go-tpm/legacy/tpm2"
	"github.com/google/go-tpm/tpmutil"
	"github.com/google/go-tpm/tpmutil/tbs"
	"golang.org/x/sys/windows"
)

var cng = windows.NewLazySystemDLL("ncrypt.dll")

type device struct {
	tpm           *attest.TPM
	provider, key uintptr
}

func (d *device) close() {
	free := cng.NewProc("NCryptFreeObject")
	if d.key != 0 {
		free.Call(d.key)
	}
	if d.provider != 0 {
		free.Call(d.provider)
	}
	if d.tpm != nil {
		d.tpm.Close()
	}
}

func utf16(s string) *uint16 {
	p, _ := windows.UTF16PtrFromString(s)
	return p
}

func property(handle uintptr, name string) ([]byte, error) {
	b := make([]byte, 65536)
	var n uint32
	rc, _, _ := cng.NewProc("NCryptGetProperty").Call(handle, uintptr(unsafe.Pointer(utf16(name))),
		uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)), uintptr(unsafe.Pointer(&n)), 0)
	if rc != 0 || n == 0 || int(n) > len(b) {
		return nil, fmt.Errorf("read %s: %#x", name, rc)
	}
	return b[:n], nil
}

func (d *device) set(name string, b []byte) error {
	if len(b) == 0 || len(b) > 4096 {
		return errors.New("bad property length")
	}
	rc, _, _ := cng.NewProc("NCryptSetProperty").Call(d.key, uintptr(unsafe.Pointer(utf16(name))),
		uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)), 0)
	if rc != 0 {
		return fmt.Errorf("set %s: %#x", name, rc)
	}
	return nil
}

func (d *device) open() (identity, error) {
	var id identity
	var err error
	d.tpm, err = attest.OpenTPM(nil)
	if err != nil {
		return id, err
	}
	eks, err := d.tpm.EKCertificates()
	if err != nil {
		return id, err
	}
	for _, ek := range eks {
		if _, ok := ek.Public.(*rsa.PublicKey); ok && ek.Certificate != nil {
			if id.EK != nil {
				return id, errors.New("ambiguous RSA EK")
			}
			id.EK = ek.Certificate.Raw
		}
	}
	if id.EK == nil {
		return id, errors.New("missing RSA EK certificate")
	}
	rc, _, _ := cng.NewProc("NCryptOpenStorageProvider").Call(uintptr(unsafe.Pointer(&d.provider)),
		uintptr(unsafe.Pointer(utf16("Microsoft Platform Crypto Provider"))), 0)
	if rc != 0 {
		return id, fmt.Errorf("open platform provider: %#x", rc)
	}
	// A null key name requests an ephemeral key. The PCP default signature hash is SHA-1.
	rc, _, _ = cng.NewProc("NCryptCreatePersistedKey").Call(d.provider, uintptr(unsafe.Pointer(&d.key)),
		uintptr(unsafe.Pointer(utf16("RSA"))), 0, 0, 0)
	if rc != 0 {
		return id, fmt.Errorf("create transient AK: %#x", rc)
	}
	for _, param := range []struct {
		name  string
		value uint32
	}{
		{"Length", 2048}, {"PCP_KEY_USAGE_POLICY", 8},
		{"PCP_RSA_SCHEME", uint32(tpm2.AlgRSASSA)}, {"PCP_RSA_SCHEME_HASH_ALG", uint32(tpm2.AlgSHA256)},
	} {
		if err = d.set(param.name, binary.LittleEndian.AppendUint32(nil, param.value)); err != nil {
			return id, err
		}
	}
	rc, _, _ = cng.NewProc("NCryptFinalizeKey").Call(d.key, 0)
	if rc != 0 {
		return id, fmt.Errorf("finalize AK: %#x", rc)
	}
	raw, err := property(d.key, "PCP_TPM12_IDBINDING")
	if err != nil {
		return id, err
	}
	id.AK, err = decodeBinding(raw)
	return id, err
}

func (d *device) activate(c attest.EncryptedCredential) ([]byte, error) {
	const activation = "PCP_TPM12_IDACTIVATION"
	if len(c.Credential) == 0 || len(c.Secret) == 0 {
		return nil, errors.New("empty activation")
	}
	if err := d.set(activation, append(c.Credential, c.Secret...)); err != nil {
		return nil, err
	}
	return property(d.key, activation)
}

func (d *device) quote(challenge []byte) (attest.Quote, error) {
	var q attest.Quote
	ctx, err := property(d.provider, "PCP_PLATFORMHANDLE")
	if err != nil || len(ctx) != 8 {
		return q, errors.New("missing 64-bit TBS context")
	}
	key, err := property(d.key, "PCP_PLATFORMHANDLE")
	if err != nil || len(key) != 4 {
		return q, errors.New("missing AK handle")
	}
	// PCP owns this TBS context and the transient TPM handle.
	t := tpmutil.FromContext(tbs.Context(binary.LittleEndian.Uint64(ctx)))
	sel := tpm2.PCRSelection{Hash: tpm2.AlgSHA256, PCRs: indices}
	q.Quote, q.Signature, err = tpm2.QuoteRaw(t, tpmutil.Handle(binary.LittleEndian.Uint32(key)), "", "", challenge, sel, tpm2.AlgNull)
	return q, err
}

func (d *device) platform() (bootEvidence, error) {
	var b bootEvidence
	all, err := d.tpm.PCRs(attest.HashSHA256)
	if err != nil {
		return b, err
	}
	for _, index := range indices {
		for _, p := range all {
			if p.Index == index {
				b.PCRs = append(b.PCRs, p)
			}
		}
	}
	b.Log, err = d.tpm.MeasurementLog()
	return b, err
}
