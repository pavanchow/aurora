//go:build darwin || linux

package main

import (
	"crypto/ed25519"
	"os"
	"strings"
	"testing"
)

func TestDurableApproval(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := initIssuer(); err != nil {
		t.Fatal(err)
	}
	if err := initIssuer(); err == nil {
		t.Fatal("issuer overwritten")
	}
	if err := create("baseline.json", encode(baseline{"ek", "pcr", "efi"})); err != nil {
		t.Fatal(err)
	}
	i, done, err := openIssuer(true)
	if err != nil {
		t.Fatal(err)
	}
	if _, release, err := openIssuer(false); err == nil {
		release()
		t.Fatal("read during update")
	}
	done()
	for _, seq := range []uint64{floor, floor + 1} {
		a := testApproval(i.key, seq)
		a.Plan.Boot = i.boot
		a.Signature = ed25519.Sign(i.key, binding("approve", a.Plan))
		if err := create(policyFile(seq), encode(a)); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile("high-water", encode(highWater{seq, digest(encode(a))}), 0600); err != nil {
			t.Fatal(err)
		}
		i, err = loadIssuer()
		if err != nil {
			t.Fatal(err)
		}
		if _, err = i.current(seq); err != nil {
			t.Fatal(err)
		}
		if _, err = i.current(seq - 1); err == nil {
			t.Fatal("retired plan accepted")
		}
		if err = i.approve(seq); err == nil || !strings.Contains(err.Error(), "advance") {
			t.Fatal("reused sequence")
		}
	}
	swap := testApproval(i.key, floor+1)
	swap.Plan.Boot = i.boot
	swap.Plan.Runtime = "swapped"
	swap.Signature = ed25519.Sign(i.key, binding("approve", swap.Plan))
	if err := os.WriteFile(policyFile(floor+1), encode(swap), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = loadIssuer(); err == nil || !strings.Contains(err.Error(), "replaced") {
		t.Fatal("same-sequence substitution")
	}
	if err := os.Remove("high-water"); err != nil {
		t.Fatal(err)
	}
	if _, err = loadIssuer(); err == nil {
		t.Fatal("missing state")
	}
}

func TestApproveRoundTrip(t *testing.T) {
	path := os.Getenv("ATTESTED_ELF")
	if path == "" {
		t.Skip("set ATTESTED_ELF to exercise the approval command")
	}
	elf, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Chdir(t.TempDir())
	if err = command([]string{"init"}); err != nil {
		t.Fatal(err)
	}
	if err = os.Mkdir("runtime", 0700); err != nil {
		t.Fatal(err)
	}
	for file, data := range map[string][]byte{
		"baseline.json": encode(baseline{"ek", "pcr", "efi"}),
		"guest.elf":     elf, "bench.exe": []byte("collector fixture"),
		"runtime/qemu-system-aarch64.exe": []byte("emulator fixture"), "runtime/lib.dll": []byte("library fixture"),
	} {
		if err = create(file, data); err != nil {
			t.Fatal(err)
		}
	}
	for _, seq := range []string{"7", "8"} {
		if err = command([]string{"approve", seq}); err != nil {
			t.Fatal(err)
		}
	}
	current, done, err := openIssuer(false)
	if err != nil {
		t.Fatal(err)
	}
	defer done()
	if _, err = current.current(7); err == nil {
		t.Fatal("retired signature still accepted")
	}
	a, err := current.current(8)
	if err != nil || a.Plan.Guest.Kernel != digest(elf) {
		t.Fatal("wrong active approval after reopen")
	}
}

func TestTransportExit(t *testing.T) {
	for _, script := range []string{"exit 1", "printf bad"} {
		err := communicate([]string{"/bin/sh", "-c", script}, func(messages) error { return nil })
		if err == nil {
			t.Fatal("accepted failed or noisy transport")
		}
	}
}
