package room

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"aurora.local/winattest/guest"
)

// Each domain includes the one authorized operation and the normalized launch.
const domain = "aurora.nitro.v1/guest-token32/x25519-hkdf-sha256-chacha20poly1305/hmac-sha256/shutdown"

func Bind(label string, parts ...any) []byte {
	data, err := json.Marshal(parts)
	if err != nil {
		panic(err)
	}
	h := sha256.New()
	h.Write([]byte(domain + "\x00" + label + "\x00"))
	h.Write(data)
	return h.Sum(nil)
}

func Fresh() []byte {
	b := make([]byte, 32)
	rand.Read(b)
	return b
}

type Room struct {
	VM      *guest.VM
	Profile guest.Profile
	Key     []byte
}

func Launch(ctx context.Context, qemu, elf string) (*Room, error) {
	image, err := os.ReadFile(elf)
	if err != nil {
		return nil, err
	}
	p, err := guest.Inspect(image)
	if err != nil {
		return nil, err
	}
	vm, err := guest.Start(ctx, qemu, image)
	if err != nil {
		return nil, fmt.Errorf("start: %w", err)
	}
	r := Room{VM: vm, Profile: p}
	if err = r.begin(); err != nil {
		vm.Close()
		return nil, err
	}
	return &r, nil
}

func (r *Room) begin() error {
	if err := r.VM.Measure(r.Profile); err != nil {
		return err
	}
	if err := r.VM.Resume(r.Profile); err != nil {
		return err
	}
	prefix, err := r.VM.Until("[attest] key ")
	if err != nil || !bytes.Contains(prefix, []byte("[entropy] source: RNDR")) ||
		bytes.Contains(prefix, []byte("[shell]")) || bytes.Count(prefix, []byte("[attest]")) != 1 {
		return errors.New("wrong guest or entropy source")
	}
	r.Key, err = r.value()
	return err
}

func (r *Room) value() ([]byte, error) {
	line, err := r.VM.Until("\n")
	if err != nil || len(line) != 66 || !bytes.HasSuffix(line, []byte("\r\n")) {
		return nil, errors.New("invalid guest line")
	}
	b, err := hex.DecodeString(string(line[:64]))
	if err != nil || hex.EncodeToString(b) != string(line[:64]) {
		return nil, errors.New("invalid guest value")
	}
	return b, nil
}

func (r *Room) Finish(binding, box []byte) ([]byte, error) {
	var line []byte
	proof := []byte{}
	if len(box) > 0 {
		if len(binding) != 32 || len(box) != 80 {
			return nil, errors.New("bad envelope size")
		}
		line = hex.AppendEncode(hex.AppendEncode(nil, binding), box)
	}
	if err := r.VM.Send(append(line, '\n')); err != nil {
		return nil, err
	}
	if len(box) == 0 {
		b, err := r.VM.Until("\n")
		if err != nil || string(b) != "[attest] denied\r\n" {
			return nil, errors.New("missing denial")
		}
	} else {
		b, err := r.VM.Until("[attest] proof ")
		if err != nil || string(b) != "[attest] proof " {
			return nil, errors.New("missing proof")
		}
		proof, err = r.value()
		if err != nil {
			return nil, err
		}
	}
	tail, err := r.VM.Until("caches flushed")
	if err != nil || !bytes.Contains(tail, []byte("[wipe] scrubbed ")) || bytes.Contains(tail, []byte("[attest]")) {
		return nil, errors.New("missing wipe marker")
	}
	if err = r.VM.Wait(); err != nil {
		return nil, errors.New("guest exit")
	}
	return proof, nil
}

// The API accepts no caller-provided token.
func Seal(key, binding []byte) (box, expected []byte, err error) {
	if len(binding) != 32 {
		return nil, nil, errors.New("binding length")
	}
	pub, err := ecdh.X25519().NewPublicKey(key)
	if err != nil {
		return nil, nil, err
	}
	pk, err := hpke.NewDHKEMPublicKey(pub)
	if err != nil {
		return nil, nil, err
	}
	token := Fresh()
	defer clear(token)
	box, err = hpke.Seal(pk, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), binding, token)
	if err != nil || len(box) != 80 {
		return nil, nil, errors.New("invalid test recipient")
	}
	h := hmac.New(sha256.New, token)
	h.Write(binding)
	return box, h.Sum(nil), nil
}

func (r *Room) SelfTest(nonce []byte) error {
	b := Bind("self-test", r.Profile, nonce, r.Key)
	box, want, err := Seal(r.Key, b)
	if err != nil {
		return err
	}
	proof, err := r.Finish(b, box)
	if err != nil {
		return err
	}
	if !hmac.Equal(proof, want) {
		return errors.New("synthetic challenge failed")
	}
	return nil
}
