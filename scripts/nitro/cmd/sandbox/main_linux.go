package main

import (
	"aurora.local/nitro/internal/pid1"
	"context"
	"errors"
	"os"
	"time"
	"unsafe"

	"aurora.local/nitro/room"
	"github.com/fxamacker/cbor/v2"
	"golang.org/x/sys/unix"
)

// Linux uapi/linux/nsm.h, _IOWR(0x0a, 0, struct nsm_raw), 64-bit Linux.
type iovec struct {
	Addr *byte
	Len  uint64
}

func attest(nonce, binding []byte) ([]byte, error) {
	request := map[string]any{"Attestation": map[string]any{"user_data": binding, "nonce": nonce, "public_key": nil}}
	b, err := cbor.Marshal(request)
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile("/dev/nsm", os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	out := make([]byte, 0x3000)
	msg := [2]iovec{{&b[0], uint64(len(b))}, {&out[0], uint64(len(out))}}
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, f.Fd(), 0xc0200a00, uintptr(unsafe.Pointer(&msg)))
	if errno != 0 {
		return nil, errno
	}
	if msg[1].Len == 0 || msg[1].Len > uint64(len(out)) {
		return nil, errors.New("NSM size")
	}
	var response struct{ Attestation struct{ Document []byte } }
	if cbor.Unmarshal(out[:msg[1].Len], &response) != nil || len(response.Attestation.Document) == 0 {
		return nil, errors.New("NSM did not issue a document")
	}
	return response.Attestation.Document, nil
}

func connect(ctx context.Context) (*os.File, error) {
	fd, err := unix.Socket(unix.AF_VSOCK, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), "vsock")
	for _, option := range []int{unix.SO_RCVTIMEO, unix.SO_SNDTIMEO} {
		if err = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, option, &unix.Timeval{Sec: 60}); err != nil {
			f.Close()
			return nil, err
		}
	}
	for i := 0; i < 30 && ctx.Err() == nil; i++ {
		err = unix.Connect(fd, &unix.SockaddrVM{CID: unix.VMADDR_CID_HOST, Port: 5005})
		if err == nil {
			return f, nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	f.Close()
	return nil, errors.New("no verifier connection")
}

func run() error {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	stream, err := connect(ctx)
	if err != nil {
		return err
	}
	defer stream.Close()
	return room.Serve(ctx, stream, "/bin/qemu-system-aarch64", "/guest.elf", attest)
}

func main() { pid1.Main(run) }
