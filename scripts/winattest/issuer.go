//go:build darwin || linux

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

func readObject(file string, dst any) error {
	b, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	return decode(b, dst)
}

func create(file string, b []byte) error {
	f, err := os.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err = f.Write(b); err != nil {
		return err
	}
	return f.Sync()
}

func initIssuer() error {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	if err = create("issuer.key", key.Seed()); err != nil {
		return err
	}
	if err = create("issuer.pub", pub); err != nil {
		return err
	}
	return create("high-water", encode(highWater{floor - 1, ""}))
}

type highWater struct {
	Sequence uint64
	Digest   string
}

type issuer struct {
	key  ed25519.PrivateKey
	pub  ed25519.PublicKey
	mark highWater
	boot baseline
}

func openIssuer(exclusive bool) (*issuer, func(), error) {
	f, err := os.Open("issuer.key")
	if err != nil {
		return nil, nil, err
	}
	how := unix.LOCK_SH
	if exclusive {
		how = unix.LOCK_EX
	}
	if err = unix.Flock(int(f.Fd()), how|unix.LOCK_NB); err != nil {
		f.Close()
		return nil, nil, err
	}
	i, err := loadIssuer()
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	return i, func() { f.Close() }, nil
}

func loadIssuer() (*issuer, error) {
	seed, err := os.ReadFile("issuer.key")
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("invalid issuer seed")
	}
	i := &issuer{key: ed25519.NewKeyFromSeed(seed)}
	clear(seed)
	i.pub, err = os.ReadFile("issuer.pub")
	if err != nil || !bytes.Equal(i.key.Public().(ed25519.PublicKey), i.pub) {
		return nil, errors.New("issuer mismatch")
	}
	if err = readObject("baseline.json", &i.boot); err != nil {
		return nil, err
	}
	if err = readObject("high-water", &i.mark); err != nil {
		return nil, err
	}
	if i.mark.Sequence == floor-1 && i.mark.Digest == "" {
		return i, nil
	}
	if _, err = i.current(i.mark.Sequence); err != nil {
		return nil, err
	}
	return i, nil
}

func policyFile(sequence uint64) string { return fmt.Sprintf("plan-%d.json", sequence) }

func (i *issuer) current(seq uint64) (*approval, error) {
	var a approval
	if seq != i.mark.Sequence || seq < floor {
		return nil, errors.New("rollback or unapproved sequence")
	}
	if err := readObject(policyFile(seq), &a); err != nil {
		return nil, err
	}
	if err := a.verify(i.pub); err != nil {
		return nil, err
	}
	if a.Plan.Sequence != seq || a.Plan.Boot != i.boot || digest(encode(a)) != i.mark.Digest {
		return nil, errors.New("plan has been replaced")
	}
	return &a, nil
}

func (i *issuer) approve(seq uint64) error {
	if seq <= i.mark.Sequence {
		return errors.New("approval sequence must advance")
	}
	p, _, err := describe(seq, i.pub, i.boot, "bench.exe")
	if err != nil {
		return err
	}
	a := approval{Plan: p, Signature: ed25519.Sign(i.key, binding("approve", p))}
	if err = a.verify(i.pub); err != nil {
		return err
	}
	if err = create(policyFile(seq), encode(a)); err != nil {
		return err
	}
	mark := highWater{seq, digest(encode(a))}
	if err = create("pending", encode(mark)); err != nil {
		return err
	}
	if err = os.Rename("pending", "high-water"); err != nil {
		return err
	}
	dir, err := os.Open(".")
	if err != nil {
		return err
	}
	defer dir.Close()
	if err = dir.Sync(); err != nil {
		return err
	}
	fmt.Printf("approved seq=%d kernel=%s loads=%s bytes=%d runtime=%s collector=%s config=%s\n", seq, p.Guest.Kernel, p.Guest.Loads, p.Guest.Bytes, p.Runtime, p.Collector, p.Guest.Config)
	return nil
}
