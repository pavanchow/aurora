// Command verify runs a synthetic challenge against an untrusted byte relay.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"aurora.local/nitro/evidence"
	"aurora.local/nitro/internal/trust"
)

func execute(ctx context.Context, args []string, t trial, o *observation) error {
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	w, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	r, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err = cmd.Start(); err != nil {
		return err
	}
	err = t.run(struct {
		io.Reader
		io.Writer
	}{r, w}, o, evidence.Verify)
	w.Close()
	if err == nil {
		var end [1]byte
		if n, e := r.Read(end[:]); n != 0 || e != io.EOF {
			err = errors.New("trailing or incomplete transport")
		}
	}
	if err != nil {
		cmd.Process.Kill()
	}
	return errors.Join(err, cmd.Wait(), ctx.Err())
}

func run() error {
	var t trial
	flag.StringVar(&t.name, "case", "", "enroll, issue, key, nonce, signature, replay, image, proof or receipt")
	elf := flag.String("elf", "", "approved attested-session ELF")
	pcr := flag.String("pcrs", "", "local PCR0/1/2/6 JSON")
	other := flag.String("other", "", "alternate PCR0/1/2/6 JSON for image control")
	parent := flag.String("parent", "", "expected EC2 parent instance")
	devices := flag.String("devices", "", "PCR5/6 JSON, created only by enroll")
	previous := flag.String("previous", "", "private prior start capture for replay")
	dir := flag.String("out", "", "new private evidence directory")
	flag.Parse()
	if flag.NArg() < 1 || *devices == "" || *dir == "" {
		return errors.New("expected flags and an executable byte relay")
	}
	var err error
	if t.profile, err = trust.Profile(*elf); err != nil {
		return err
	}
	if t.pins, err = trust.Read(*pcr, 0, 1, 2, 6); err != nil {
		return err
	}
	if t.pins[4], err = trust.Parent(*parent); err != nil {
		return err
	}
	if t.name != "enroll" {
		d, err := trust.Read(*devices, 5, 6)
		if err != nil {
			return err
		}
		if !bytes.Equal(t.pins[6], d[6]) {
			return errors.New("enrollment disagrees with offline EIF")
		}
		t.pins[5] = d[5]
	}
	switch t.name {
	case "enroll", "issue", "key", "nonce", "signature", "receipt", "proof":
	case "image":
		if t.other, err = trust.Read(*other, 0, 1, 2, 6); err != nil {
			return err
		}
	case "replay":
		if t.replay, err = os.ReadFile(*previous); err != nil {
			return err
		}
	default:
		return errors.New("invalid trial")
	}
	if err = os.Mkdir(*dir, 0700); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 140*time.Second)
	defer cancel()
	var o observation
	err = execute(ctx, flag.Args(), t, &o)
	for name, b := range map[string][]byte{"start": o.start, "envelope": o.envelope, "proof": o.proof, "exit": o.exit} {
		if b != nil {
			err = errors.Join(err, trust.NewFile(filepath.Join(*dir, name), b))
		}
	}
	if err == nil && t.name == "enroll" {
		err = trust.NewFile(*devices, trust.Encode(o.devices))
	}
	if err != nil {
		return fmt.Errorf("inconclusive, token possibly sent=%t: %w", o.released, err)
	}
	reason := "none"
	if t.refusal() != nil {
		reason = t.refusal().Error()
	}
	fmt.Printf("sandbox case=%s envelope=%t proof=%t authentic_exit=%t control_refusal=%q start_sha256=%x exit_sha256=%x\n", t.name, o.released, o.proofOK, o.complete, reason, sha256.Sum256(o.start), sha256.Sum256(o.exit))
	return nil
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
