//go:build darwin || linux

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"time"

	"github.com/google/go-attestation/attest"
)

type verifier struct {
	issuer  *issuer
	request request
	boot    baseline
	events  int
}

type messages interface {
	send(any) error
	receive(any) error
}

func (v *verifier) verify(w messages) error {
	if err := w.send(v.request); err != nil {
		return err
	}
	var id identity
	if err := w.receive(&id); err != nil {
		return err
	}
	ek, err := endorsement(id.EK)
	if err != nil {
		return err
	}
	ak, err := checkAK(id.AK)
	if err != nil {
		return err
	}
	params := attest.ActivationParameters{EK: ek, AK: id.AK}
	secret, challenge, err := params.Generate()
	if err != nil {
		return errors.New("make credential failed")
	}
	defer clear(secret)
	if err = w.send(challenge); err != nil {
		return err
	}
	var ev evidence
	if err = w.receive(&ev); err != nil {
		return err
	}
	activation := binding("activate", id, *challenge)
	if !hmac.Equal(ev.Proof, proof(secret, activation)) {
		return errors.New("credential activation proof")
	}
	first := binding("platform", v.request, activation, digest(ev.Boot.Log))
	if err = verifyQuote(ak, ev.Quote, ev.Boot.PCRs, first); err != nil {
		return err
	}
	boot, events, err := checkBoot(id.EK, ev.Boot)
	if err != nil {
		return err
	}
	v.boot, v.events = boot, events
	if v.request.Launch == nil {
		return nil
	}
	if boot != v.issuer.boot || boot != v.request.Launch.Plan.Boot {
		return errors.New("enrolled baseline differs")
	}
	grant := proceed{Nonce: random32()}
	resume := binding("resume", first, ev.Quote, grant.Nonce)
	grant.Signature = ed25519.Sign(v.issuer.key, resume)
	if err = w.send(grant); err != nil {
		return err
	}
	var s session
	if err = w.receive(&s); err != nil {
		return err
	}
	h, err := validateSession(ak, ev, resume, s)
	if err != nil {
		if sendErr := w.send(envelope{}); sendErr != nil {
			return sendErr
		}
		var end receipt
		if readErr := w.receive(&end); readErr != nil {
			return readErr
		}
		if end.Proof != nil || !end.Shutdown {
			return errors.New("denied session did not report shutdown")
		}
		return fmt.Errorf("withheld before release: %w", err)
	}
	token := random32()
	defer clear(token)
	box, err := seal(s.Public, h, token)
	if err != nil {
		return err
	}
	if err = w.send(box); err != nil {
		return err
	}
	var end receipt
	if err = w.receive(&end); err != nil {
		return err
	}
	if !end.Shutdown || !hmac.Equal(end.Proof, proof(token, h)) {
		return errors.New("guest key confirmation or shutdown failed")
	}
	return nil
}

func validateSession(ak *attest.AKPublic, ev evidence, resume []byte, s session) ([]byte, error) {
	if len(s.Public) != 32 {
		return nil, errors.New("missing session key")
	}
	h := binding("session", resume, s.Public)
	if err := verifyQuote(ak, s.Quote, ev.Boot.PCRs, h); err != nil {
		return nil, err
	}
	first, second := ev.Quote.Quote, s.Quote.Quote
	// A second quote must be in the same TPM reset/restart interval, from the same qualified name.
	if len(first) != 145 || !bytes.Equal(first[8:42], second[8:42]) || !bytes.Equal(first[84:101], second[84:101]) ||
		binary.BigEndian.Uint64(first[76:84]) > binary.BigEndian.Uint64(second[76:84]) {
		return nil, errors.New("TPM changed during launch")
	}
	return h, nil
}

func communicate(transport []string, exchange func(messages) error) error {
	if len(transport) == 0 {
		return errors.New("missing collector transport")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, transport[0], transport[1:]...)
	cmd.Stderr = os.Stderr
	in, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err = cmd.Start(); err != nil {
		return err
	}
	ch := connect(ctx, out, in)
	err = exchange(ch)
	in.Close()
	if err == nil && (ch.reader.Scan() || ch.reader.Err() != nil) {
		cancel()
		err = errors.New("trailing collector output")
	}
	if wait := cmd.Wait(); wait != nil && err == nil {
		return errors.New("collector transport failed")
	}
	return err
}

func (v verifier) run(transport []string) error {
	if err := communicate(transport, v.verify); err != nil {
		return err
	}
	if v.request.Launch == nil {
		if err := create("baseline.json", encode(v.boot)); err != nil {
			return err
		}
	}
	fmt.Printf("verified STM EK + transient AK activation, RSASSA-SHA256 quote, PCR 0/2/4/7 replay (%d events), Secure Boot enabled, measured signed EFI\n", v.events)
	if v.request.Launch != nil {
		fmt.Println("verified session quote, guest proof of synthetic token, wipe marker and QEMU exit 0")
	}
	return nil
}

func command(args []string) error {
	if len(args) == 1 && args[0] == "init" {
		return initIssuer()
	}
	v := verifier{request: request{Nonce: random32()}}
	if len(args) >= 2 && args[0] == "enroll" {
		return v.run(args[1:])
	}
	if len(args) >= 2 {
		seq, err := strconv.ParseUint(args[1], 10, 64)
		if err != nil {
			return errors.New("bad sequence")
		}
		i, closeIssuer, err := openIssuer(args[0] == "approve")
		if err != nil {
			return err
		}
		defer closeIssuer()
		defer clear(i.key)
		if args[0] == "approve" && len(args) == 2 {
			return i.approve(seq)
		}
		if args[0] == "run" {
			v.request.Launch, err = i.current(seq)
			if err != nil {
				return err
			}
			v.issuer = i
			return v.run(args[2:])
		}
	}
	return errors.New("usage: bench init | enroll <transport...> | approve N | run N <transport...>")
}

func main() {
	if err := command(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "verifier stopped:", err)
		os.Exit(1)
	}
}
