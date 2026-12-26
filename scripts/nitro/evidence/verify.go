package evidence

import (
	"bytes"
	"crypto/sha512"
	"crypto/subtle"
	"errors"
	"math"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/veraison/go-cose"
)

var (
	ErrSignature = errors.New("invalid Nitro signature")
	ErrBinding   = errors.New("attestation binding mismatch")
	ErrPCR       = errors.New("PCR mismatch")
)

type Policy struct {
	Kind     string
	Nonce    []byte
	UserData []byte
	PCRs     map[int][]byte
	Now      time.Time
}

type Document struct {
	ModuleID  string
	Timestamp uint64
	PCRs      map[int][]byte
}

var payloadDecoder = func() cbor.DecMode {
	// CBOR undefined would otherwise look like an absent public key.
	simple, err := cbor.NewSimpleValueRegistryFromDefaults(cbor.WithRejectedSimpleValue(23))
	if err != nil {
		panic(err)
	}
	mode, err := (cbor.DecOptions{
		SimpleValues:     simple,
		DupMapKey:        cbor.DupMapKeyEnforcedAPF,
		TagsMd:           cbor.TagsForbidden,
		MaxNestedLevels:  4,
		MaxArrayElements: 16,
		MaxMapPairs:      32,
	}).DecMode()
	if err != nil {
		panic(err)
	}
	return mode
}()

func (p Policy) measurementField() (string, error) {
	if len(p.Nonce) == 0 || len(p.Nonce) > 512 || len(p.UserData) == 0 || len(p.UserData) > 512 {
		return "", errors.New("missing or oversized expected binding")
	}
	for i, value := range p.PCRs {
		if i < 0 || i > 31 || len(value) != sha512.Size384 {
			return "", errors.New("invalid expected PCR")
		}
	}
	switch p.Kind {
	case "sandbox":
		if measured(p.PCRs[0]) {
			return "pcrs", nil
		}
	case "tpm":
		if measured(p.PCRs[4]) && measured(p.PCRs[7]) {
			return "nitrotpm_pcrs", nil
		}
	default:
		return "", errors.New("unsupported evidence kind")
	}
	return "", errors.New("missing or zero required PCR policy")
}

func measured(value []byte) bool {
	var zero [sha512.Size384]byte
	return len(value) == len(zero) && !bytes.Equal(value, zero[:])
}

func Verify(raw []byte, want Policy) (*Document, error) {
	return verify(raw, want, nitroRootSHA256)
}

func verify(raw []byte, want Policy, pin string) (*Document, error) {
	field, err := want.measurementField()
	if err != nil {
		return nil, err
	}
	now := want.Now
	if now.IsZero() {
		now = time.Now()
	}
	if len(raw) == 0 || len(raw) > 16*1024 {
		return nil, errors.New("invalid attestation size")
	}
	var msg cose.UntaggedSign1Message
	if err := msg.UnmarshalCBOR(bytes.TrimPrefix(raw, []byte{0xd2})); err != nil {
		return nil, errors.New("malformed COSE Sign1")
	}
	alg, err := msg.Headers.Protected.Algorithm()
	if err != nil || alg != cose.AlgorithmES384 || len(msg.Headers.Protected) != 1 ||
		len(msg.Headers.Unprotected) != 0 || len(msg.Signature) != 96 {
		return nil, errors.New("invalid Nitro COSE profile")
	}

	var claims map[string]any
	if err := payloadDecoder.Unmarshal(msg.Payload, &claims); err != nil {
		return nil, errors.New("malformed attestation payload")
	}
	publicKey := claims["public_key"]
	delete(claims, "public_key")
	module, _ := claims["module_id"].(string)
	ts, _ := claims["timestamp"].(uint64)
	if len(claims) != 8 || len(module) == 0 || len(module) > 256 || claims["digest"] != "SHA384" ||
		ts == 0 || ts > math.MaxInt64 {
		return nil, errors.New("invalid Nitro claims")
	}
	issued := time.UnixMilli(int64(ts))
	if issued.Before(now.Add(-5*time.Minute)) || issued.After(now.Add(30*time.Second)) {
		return nil, errors.New("attestation outside freshness window")
	}
	key, err := signingKey(claims, pin, now, issued)
	if err != nil {
		return nil, err
	}
	verifier, err := cose.NewVerifier(cose.AlgorithmES384, key)
	if err != nil || msg.Verify(nil, verifier) != nil {
		return nil, ErrSignature
	}

	if publicKey != nil {
		return nil, errors.New("unexpected attested public key")
	}
	nonce, _ := claims["nonce"].([]byte)
	data, _ := claims["user_data"].([]byte)
	if subtle.ConstantTimeCompare(nonce, want.Nonce) != 1 || subtle.ConstantTimeCompare(data, want.UserData) != 1 {
		return nil, ErrBinding
	}
	registers, _ := claims[field].(map[any]any)
	if len(registers) == 0 {
		return nil, errors.New("missing PCRs or wrong evidence kind")
	}
	pcrs := make(map[int][]byte, len(registers))
	for index, value := range registers {
		i, ok := index.(uint64)
		pcr, _ := value.([]byte)
		if !ok || i > 31 || len(pcr) != sha512.Size384 {
			return nil, errors.New("invalid attested PCR")
		}
		pcrs[int(i)] = pcr
	}
	// Ordinary Enclaves share the same NSM root and schema but lack Sandbox device and image measurements.
	if want.Kind == "sandbox" && (!measured(pcrs[5]) || !measured(pcrs[6])) {
		return nil, errors.New("missing Sandbox device or image measurement")
	}
	for i, expected := range want.PCRs {
		if !bytes.Equal(pcrs[i], expected) {
			return nil, ErrPCR
		}
	}
	return &Document{ModuleID: module, Timestamp: ts, PCRs: pcrs}, nil
}
