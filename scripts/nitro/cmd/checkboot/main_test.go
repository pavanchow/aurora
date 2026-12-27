package main

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	"aurora.local/nitro/room"
)

func TestSingleUse(t *testing.T) {
	d := t.TempDir()
	nonce := room.Fresh()
	var wg sync.WaitGroup
	var n atomic.Int32
	for range 12 {
		wg.Go(func() {
			if consume(d, nonce) == nil {
				n.Add(1)
			}
		})
	}
	wg.Wait()
	if n.Load() != 1 || !errors.Is(consume(d, nonce), errReplay) || consume(d, nonce[:31]) == nil || consume(d, room.Fresh()) != nil {
		t.Fatal("challenge consumption was not exclusive")
	}
}

func TestBrokenLedgerIsNotReplay(t *testing.T) {
	d := t.TempDir()
	nonce := room.Fresh()
	path := filepath.Join(d, fmt.Sprintf("%x", sha256.Sum256(nonce)))
	check := func(dir string) {
		t.Helper()
		if err := consume(dir, nonce); err == nil || errors.Is(err, errReplay) {
			t.Fatal("misclassified a ledger failure")
		}
	}
	check(filepath.Join(d, "missing"))
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	check(d)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(t.TempDir(), path); err != nil {
		t.Fatal(err)
	}
	check(d)
}
