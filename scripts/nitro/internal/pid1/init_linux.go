// Package pid1 starts a single program in a RAM-only ARM64 Linux initramfs.
package pid1

import (
	"fmt"
	"os"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

func prepare() error {
	for _, fs := range []struct{ path, kind string }{{"/dev", "devtmpfs"}, {"/proc", "proc"}, {"/sys", "sysfs"}} {
		if err := unix.Mount(fs.kind, fs.path, fs.kind, 0, ""); err != nil {
			return fmt.Errorf("%s: %w", fs.kind, err)
		}
	}
	modules, err := os.ReadFile("/order")
	if err != nil {
		return err
	}
	for name := range strings.FieldsSeq(string(modules)) {
		f, err := os.Open(name)
		if err != nil {
			return err
		}
		err = unix.FinitModule(int(f.Fd()), "", 0)
		f.Close()
		if err != nil {
			return fmt.Errorf("module %s: %w", name, err)
		}
	}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	req, err := unix.NewIfreq("lo")
	if err != nil {
		return err
	}
	if err = unix.IoctlIfreq(fd, unix.SIOCGIFFLAGS, req); err != nil {
		return err
	}
	req.SetUint16(req.Uint16() | unix.IFF_UP)
	return unix.IoctlIfreq(fd, unix.SIOCSIFFLAGS, req)
}

func halt() {
	// The sandbox and the EC2 instance have no writable volumes.
	unix.Reboot(unix.LINUX_REBOOT_CMD_POWER_OFF)
	os.Exit(1)
}

func Main(run func() error) {
	if os.Getpid() != 1 {
		fmt.Fprintln(os.Stderr, "requires disposable initramfs")
		os.Exit(1)
	}
	time.AfterFunc(120*time.Second, halt)
	err := prepare()
	if err == nil {
		err = run()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "session stopped:", err)
	}
	halt()
}
