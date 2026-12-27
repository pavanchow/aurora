// EC2 guest PID 1. Its only external output is the console.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"aurora.local/nitro/internal/boot"
	"aurora.local/nitro/internal/pid1"
	"aurora.local/nitro/internal/trust"
	"aurora.local/nitro/room"
	"golang.org/x/sys/unix"
)

func secure() error {
	const path = "/sys/firmware/efi/efivars"
	if err := unix.Mount("efivarfs", path, "efivarfs", unix.MS_RDONLY, ""); err != nil {
		return err
	}
	for name, expected := range map[string]byte{"SecureBoot": 1, "SetupMode": 0} {
		data, err := os.ReadFile(path + "/" + name + "-8be4df61-93ca-11d2-aa0d-00e098032b8c")
		if err != nil || len(data) != 5 || data[4] != expected {
			return fmt.Errorf("unexpected %s", name)
		}
	}
	return nil
}

func run() error {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	if err := secure(); err != nil {
		return err
	}
	fmt.Println("UKI SecureBoot=1 SetupMode=0")
	nonce, err := os.ReadFile("/nonce")
	if err != nil || len(nonce) != 32 {
		return errors.New("missing preboot challenge")
	}
	r, err := room.Launch(ctx, "/bin/qemu-system-aarch64", "/guest.elf")
	if err != nil {
		return err
	}
	defer r.VM.Close()
	if err = r.SelfTest(nonce); err != nil {
		return err
	}
	fmt.Println("UKI Aurora launch, local proof and exit observed")
	tag, err := os.ReadFile("/sys/devices/virtual/dmi/id/board_asset_tag")
	id := strings.TrimSpace(string(tag))
	if err != nil || !trust.Instance(id) {
		return errors.New("missing instance binding")
	}
	if err = os.WriteFile("/tmp/binding", boot.Binding(r.Profile, nonce, r.Key, id), 0600); err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, "/bin/nitro-tpm-attest", "--nonce", "/nonce", "--user-data", "/tmp/binding")
	cmd.Env = []string{"TSS2_LOG=all+NONE"}
	doc, err := cmd.Output()
	if err != nil {
		return fmt.Errorf("NitroTPM unavailable: %w", err)
	}
	frame, err := boot.Encode(r.Key, doc)
	if err != nil {
		return err
	}
	if _, err = os.Stdout.Write(frame); err != nil {
		return err
	}
	if _, err := unix.IoctlGetTermios(int(os.Stdout.Fd()), unix.TCGETS); err == nil {
		_ = unix.IoctlSetInt(int(os.Stdout.Fd()), unix.TCSBRK, 1)
	}
	// Leave time for an EC2 serial capture while the instance is running.
	time.Sleep(50 * time.Second)
	return nil
}

func main() { pid1.Main(run) }
