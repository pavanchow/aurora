package main

import (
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
	if n.Load() != 1 || consume(d, nonce) == nil || consume(d, nonce[:31]) == nil || consume(d, room.Fresh()) != nil {
		t.Fatal("challenge consumption was not exclusive")
	}
}
