package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hpke"
	"encoding/hex"
	"errors"

	"aurora.local/winattest/guest"
)

func seal(public, info, token []byte) (envelope, error) {
	if len(info) != 32 || len(token) != 32 {
		return envelope{}, errors.New("invalid session inputs")
	}
	pub, err := ecdh.X25519().NewPublicKey(public)
	if err != nil {
		return envelope{}, err
	}
	pk, err := hpke.NewDHKEMPublicKey(pub)
	if err != nil {
		return envelope{}, err
	}
	ciphertext, err := hpke.Seal(pk, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), info, token)
	if err != nil || len(ciphertext) != 80 {
		return envelope{}, errors.New("invalid recipient")
	}
	return envelope{ciphertext}, nil
}

func readHex(line []byte) ([]byte, error) {
	if len(line) != 66 || !bytes.HasSuffix(line, []byte("\r\n")) {
		return nil, errors.New("invalid guest line")
	}
	b, err := hex.DecodeString(string(line[:64]))
	if err != nil || hex.EncodeToString(b) != string(line[:64]) {
		return nil, errors.New("invalid guest hex")
	}
	return b, nil
}

func guestPublic(vm *guest.VM) ([]byte, error) {
	start, err := vm.Until("[attest] key ")
	if err != nil {
		return nil, err
	}
	if !bytes.Contains(start, []byte("[entropy] source: RNDR")) || bytes.Contains(start, []byte("[shell]")) {
		return nil, errors.New("unexpected guest mode or entropy source")
	}
	line, err := vm.Until("\n")
	if err != nil {
		return nil, err
	}
	return readHex(line)
}

func finish(vm *guest.VM, info []byte, box envelope) (receipt, error) {
	var result receipt
	var line []byte
	if box.Ciphertext != nil {
		if len(info) != 32 || len(box.Ciphertext) != 80 {
			return result, errors.New("invalid envelope")
		}
		line = hex.AppendEncode(hex.AppendEncode(nil, info), box.Ciphertext)
	}
	if err := vm.Send(append(line, '\n')); err != nil {
		return result, err
	}
	reply, err := vm.Until("\n")
	if err != nil {
		return result, err
	}
	if box.Ciphertext == nil {
		if string(reply) != "[attest] denied\r\n" {
			return result, errors.New("guest did not confirm denial")
		}
	} else {
		body, ok := bytes.CutPrefix(reply, []byte("[attest] proof "))
		if !ok {
			return result, errors.New("missing guest proof")
		}
		if result.Proof, err = readHex(body); err != nil {
			return result, err
		}
	}
	tail, err := vm.Until("caches flushed")
	if err != nil || !bytes.Contains(tail, []byte("[wipe] scrubbed ")) || bytes.Contains(tail, []byte("[attest]")) {
		return result, errors.New("missing guest shutdown marker")
	}
	if err = vm.Wait(); err != nil {
		return result, err
	}
	result.Shutdown = true
	return result, nil
}
