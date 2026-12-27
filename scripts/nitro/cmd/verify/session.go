package main

import (
	"bytes"
	"crypto/hmac"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"

	"aurora.local/nitro/evidence"
	"aurora.local/nitro/internal/trust"
	"aurora.local/nitro/room"
	"aurora.local/winattest/guest"
)

type trial struct {
	name    string
	profile guest.Profile
	pins    trust.Pins
	other   trust.Pins
	replay  []byte
}

type observation struct {
	released        bool
	proofOK         bool
	complete        bool
	start, exit     []byte
	envelope, proof []byte
	devices         trust.Pins
}

type checker func([]byte, evidence.Policy) (*evidence.Document, error)

func change(b []byte) []byte {
	c := bytes.Clone(b)
	c[len(c)-1] ^= 1
	return c
}

func (t trial) refusal() error {
	switch t.name {
	case "key", "nonce", "proof", "replay":
		return evidence.ErrBinding
	case "signature", "receipt":
		return evidence.ErrSignature
	case "image":
		return evidence.ErrPCR
	default:
		return nil
	}
}

func (t trial) rejected(raw []byte, want evidence.Policy, check checker) error {
	doc, err := check(raw, want)
	if doc != nil || err == nil {
		return errors.New("control unexpectedly accepted")
	}
	if !errors.Is(err, t.refusal()) {
		return fmt.Errorf("wrong control refusal: %w", err)
	}
	return nil
}

func (t trial) authorize(packet []byte, want evidence.Policy, check checker) (*evidence.Document, bool, error) {
	// Controls must establish an authentic current launch even when testing a bad offer.
	raw := packet[32:]
	actual := want
	if t.name == "image" {
		if len(t.other) != 4 || !bytes.Equal(want.PCRs[2], t.other[2]) {
			return nil, false, errors.New("unexpected image control")
		}
		actual.PCRs = maps.Clone(want.PCRs)
		for _, i := range []int{0, 1, 6} {
			if len(t.other[i]) != 48 || bytes.Equal(want.PCRs[i], t.other[i]) {
				return nil, false, errors.New("unchanged or missing image measurement")
			}
			actual.PCRs[i] = t.other[i]
		}
	}
	first, err := check(raw, actual)
	if err != nil {
		return nil, false, fmt.Errorf("start: %w", err)
	}
	switch t.name {
	case "enroll":
		return first, false, nil
	case "issue", "receipt", "proof":
		return first, true, nil
	case "key":
		want.UserData = room.Bind("start", t.profile, want.Nonce, change(packet[:32]))
	case "nonce":
		want.Nonce = change(want.Nonce)
	case "signature":
		raw = change(raw)
	case "replay":
		if len(t.replay) < 65 || bytes.Equal(t.replay[:32], want.Nonce) || bytes.Equal(t.replay[32:], packet) {
			return nil, false, errors.New("missing distinct prior launch")
		}
		prior := want
		prior.Nonce = t.replay[:32]
		prior.UserData = room.Bind("start", t.profile, prior.Nonce, t.replay[32:64])
		if _, err := check(t.replay[64:], prior); err != nil {
			return nil, false, fmt.Errorf("prior launch: %w", err)
		}
		want.UserData = room.Bind("start", t.profile, want.Nonce, t.replay[32:64])
		raw = t.replay[64:]
	case "image":
	default:
		return nil, false, errors.New("unknown trial")
	}
	if err := t.rejected(raw, want, check); err != nil {
		return nil, false, err
	}
	return first, false, nil
}

func (t trial) run(ch io.ReadWriter, o *observation, check checker) error {
	nonce := room.Fresh()
	if err := room.Send(ch, nonce); err != nil {
		return err
	}
	packet, err := room.Receive(ch, 33, 16416)
	if err != nil {
		return fmt.Errorf("start message: %w", err)
	}
	o.start = slices.Concat(nonce, packet)
	binding := room.Bind("start", t.profile, nonce, packet[:32])
	want := evidence.Policy{Kind: "sandbox", Nonce: nonce, UserData: binding, PCRs: t.pins}
	first, issue, err := t.authorize(packet, want, check)
	if err != nil {
		// No valid start means no trustworthy teardown receipt.
		_ = room.Send(ch, nil)
		return err
	}
	o.devices = trust.Pins{5: first.PCRs[5], 6: first.PCRs[6]}
	ctxHash := room.Bind("envelope", binding, packet[32:])
	box := []byte{}
	var expected []byte
	if issue {
		box, expected, err = room.Seal(packet[:32], ctxHash)
		if err != nil {
			return err
		}
		// Even a transport error after this point may have delivered the ciphertext.
		o.released = true
	}
	o.envelope = bytes.Clone(box)
	if err = room.Send(ch, box); err != nil {
		return err
	}
	proof, err := room.Receive(ch, len(expected), len(expected))
	if err != nil {
		return fmt.Errorf("proof message: %w", err)
	}
	o.proof = proof
	if !hmac.Equal(proof, expected) {
		return errors.New("incorrect guest proof")
	}
	o.proofOK = issue
	o.exit, err = room.Receive(ch, 1, 16384)
	if err != nil {
		return fmt.Errorf("receipt message: %w", err)
	}
	want.UserData = room.Bind("exit", ctxHash, box, proof)
	want.PCRs = first.PCRs
	last, err := check(o.exit, want)
	if err != nil {
		return fmt.Errorf("receipt: %w", err)
	}
	if last.ModuleID != first.ModuleID || last.Timestamp < first.Timestamp ||
		!maps.EqualFunc(first.PCRs, last.PCRs, bytes.Equal) {
		return errors.New("different or reordered receipt")
	}
	if t.name == "receipt" || t.name == "proof" {
		raw := o.exit
		if t.name == "proof" {
			want.UserData = room.Bind("exit", ctxHash, box, change(proof))
		} else {
			raw = change(raw)
		}
		if err = t.rejected(raw, want, check); err != nil {
			return err
		}
	}
	o.complete = true
	return nil
}
