package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"aurora.local/winattest/guest"
	"github.com/google/go-attestation/attest"
)

func prepare(ctx context.Context, a *approval) (*guest.VM, ed25519.PublicKey, error) {
	key, err := os.ReadFile("issuer.pub")
	if err != nil {
		return nil, nil, err
	}
	if err = a.verify(key); err != nil {
		return nil, nil, err
	}
	exe, err := os.Executable()
	if err != nil {
		return nil, nil, err
	}
	p, image, err := describe(a.Plan.Sequence, key, a.Plan.Boot, exe)
	if err != nil {
		return nil, nil, err
	}
	if p != a.Plan {
		return nil, nil, errors.New("signed input mismatch before QEMU")
	}
	vm, err := guest.Start(ctx, filepath.Join("runtime", "qemu-system-aarch64.exe"), image)
	if err != nil {
		return nil, nil, err
	}
	if err = vm.Measure(a.Plan.Guest); err != nil {
		vm.Close()
		return nil, nil, err
	}
	return vm, key, nil
}

func collect(ctx context.Context, w *wire) error {
	var req request
	if err := w.receive(&req); err != nil {
		return err
	}
	if len(req.Nonce) != 32 {
		return errors.New("invalid nonce")
	}
	var vm *guest.VM
	var key ed25519.PublicKey
	if req.Launch != nil {
		var err error
		vm, key, err = prepare(ctx, req.Launch)
		if err != nil {
			return err
		}
		defer vm.Close()
	}
	var d device
	defer d.close()
	id, err := d.open()
	if err != nil {
		return err
	}
	if err = w.send(id); err != nil {
		return err
	}
	var challenge attest.EncryptedCredential
	if err = w.receive(&challenge); err != nil {
		return err
	}
	secret, err := d.activate(challenge)
	if err != nil {
		return err
	}
	activation := binding("activate", id, challenge)
	ev := evidence{Proof: proof(secret, activation)}
	clear(secret)
	if ev.Boot, err = d.platform(); err != nil {
		return err
	}
	first := binding("platform", req, activation, digest(ev.Boot.Log))
	if ev.Quote, err = d.quote(first); err != nil {
		return err
	}
	if err = w.send(ev); err != nil || vm == nil {
		return err
	}
	var grant proceed
	if err = w.receive(&grant); err != nil {
		return err
	}
	resume := binding("resume", first, ev.Quote, grant.Nonce)
	if len(grant.Nonce) != 32 || !ed25519.Verify(key, resume, grant.Signature) {
		return errResume
	}
	if err = vm.Resume(req.Launch.Plan.Guest); err != nil {
		return err
	}
	var s session
	s.Public, err = guestPublic(vm)
	if err != nil {
		return err
	}
	delivered := false
	defer func() {
		if !delivered {
			_, _ = finish(vm, nil, envelope{})
		}
	}()
	second := binding("session", resume, s.Public)
	if s.Quote, err = d.quote(second); err != nil {
		return err
	}
	if err = w.send(s); err != nil {
		return err
	}
	var box envelope
	if err = w.receive(&box); err != nil {
		return err
	}
	if box.Ciphertext != nil && len(box.Ciphertext) != 80 {
		return errors.New("invalid envelope length")
	}
	delivered = true
	result, err := finish(vm, second, box)
	if err != nil {
		return err
	}
	return w.send(result)
}

func main() {
	if len(os.Args) != 2 || os.Args[1] != "collect" {
		fmt.Fprintln(os.Stderr, "usage: bench.exe collect")
		os.Exit(2)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	w := connect(ctx, os.Stdin, os.Stdout)
	if err := collect(ctx, w); err != nil {
		switch err {
		case errApproval:
			_ = w.send(refusal{"approval"})
		case errResume:
			_ = w.send(refusal{"resume"})
		}
		fmt.Fprintln(os.Stderr, "collector stopped:", err)
		os.Exit(1)
	}
}
