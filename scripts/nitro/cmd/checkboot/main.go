// Command checkboot consumes one precommitted challenge after a measured UKI boot.
package main

import (
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"aurora.local/nitro/evidence"
	"aurora.local/nitro/internal/boot"
	"aurora.local/nitro/internal/trust"
)

var errReplay = errors.New("challenge already used")

func consume(dir string, nonce []byte) error {
	if dir == "" || len(nonce) != 32 {
		return errors.New("missing local challenge ledger")
	}
	name := fmt.Sprintf("%x", sha256.Sum256(nonce))
	path := filepath.Join(dir, name)
	if err := os.Mkdir(path, 0700); err != nil {
		if errors.Is(err, os.ErrExist) {
			if st, e := os.Lstat(path); e == nil && st.IsDir() {
				return errReplay
			}
		}
		return fmt.Errorf("challenge ledger write: %w", err)
	}
	return nil
}

func run() error {
	elf := flag.String("elf", "", "approved attested-session ELF")
	pins := flag.String("pcrs", "", "predicted UKI measurements")
	console := flag.String("console", "", "raw EC2 console log")
	challenge := flag.String("nonce", "", "precommitted binary nonce")
	instance := flag.String("instance", "", "EC2 instance ID from launch")
	ledger := flag.String("ledger", "", "existing operator-owned ledger directory")
	flag.Parse()
	if !trust.Instance(*instance) || flag.NArg() != 0 {
		return errors.New("expected a launch instance")
	}
	p, err := trust.Profile(*elf)
	if err != nil {
		return err
	}
	expected, err := trust.Read(*pins, 4, 7, 12)
	if err != nil {
		return err
	}
	nonce, err := os.ReadFile(*challenge)
	if err != nil || len(nonce) != 32 {
		return errors.New("expected 32-byte local challenge")
	}
	data, err := os.ReadFile(*console)
	if err != nil {
		return err
	}
	key, doc, err := boot.Decode(data)
	if err != nil {
		return err
	}
	policy := evidence.Policy{Kind: "tpm", Nonce: nonce, PCRs: expected, UserData: boot.Binding(p, nonce, key, *instance)}
	if _, err = evidence.Verify(doc, policy); err != nil {
		return err
	}
	if err = consume(*ledger, nonce); err != nil {
		return err
	}
	fmt.Printf("NitroTPM PCR4/7/12 matched, challenge consumed, supervised self-test bound, document_sha256=%x\n", sha256.Sum256(doc))
	return nil
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
