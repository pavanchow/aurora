// This binary is never included in an attested image.
package main

import (
	"context"
	"fmt"
	"time"

	"aurora.local/nitro/internal/pid1"
	"aurora.local/nitro/room"
)

func main() {
	pid1.Main(func() error {
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		r, err := room.Launch(ctx, "/bin/qemu-system-aarch64", "/guest.elf")
		if err != nil {
			return err
		}
		defer r.VM.Close()
		if err = r.SelfTest(room.Fresh()); err != nil {
			return err
		}
		fmt.Printf("local rehearsal, no AWS evidence: ELF=%s loads=%s bytes=%d token proof and exit OK\n", r.Profile.Kernel, r.Profile.Loads, r.Profile.Bytes)
		return nil
	})
}
