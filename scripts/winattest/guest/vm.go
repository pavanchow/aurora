package guest

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
)

func arguments(port string) []string {
	return []string{
		"-S", "-machine", "virt,gic-version=2", "-accel", "tcg", "-cpu", "max", "-m", "512",
		"-smp", "1", "-display", "none", "-nodefaults", "-no-reboot", "-nic", "none",
		"-qmp", "stdio", "-chardev", "socket,id=uart,host=127.0.0.1,port=" + port + ",server=off",
		"-serial", "chardev:uart", "-kernel", "guest.elf",
	}
}

// A VM has one supervisor. The local OS, QEMU and loopback transport are trusted.
type VM struct {
	dir     string
	cmd     *exec.Cmd
	kernel  string
	loads   []segment
	qmp     monitor
	uart    net.Conn
	reader  *bufio.Reader
	stop    func() bool
	running bool
}

func Start(ctx context.Context, executable string, image []byte) (*VM, error) {
	loads, err := segments(image)
	if err != nil {
		return nil, err
	}
	path, err := exec.LookPath(executable)
	if err != nil {
		return nil, err
	}
	path, err = filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp("", "aurora-launch-")
	if err != nil {
		return nil, err
	}
	v := &VM{dir: dir, kernel: digest(image), loads: loads}
	if err := v.launch(ctx, path, image); err != nil {
		v.Close()
		return nil, err
	}
	return v, nil
}

func (v *VM) launch(ctx context.Context, executable string, image []byte) error {
	if err := os.WriteFile(filepath.Join(v.dir, "guest.elf"), image, 0600); err != nil {
		return err
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer listener.Close()
	stopAccept := context.AfterFunc(ctx, func() { listener.Close() })
	defer stopAccept()
	port := strconv.Itoa(listener.Addr().(*net.TCPAddr).Port)
	v.cmd = exec.CommandContext(ctx, executable, arguments(port)...)
	v.cmd.Dir = v.dir
	v.cmd.Stderr = os.Stderr
	in, err := v.cmd.StdinPipe()
	if err != nil {
		return err
	}
	out, err := v.cmd.StdoutPipe()
	if err != nil {
		in.Close()
		return err
	}
	if err := v.cmd.Start(); err != nil {
		return err
	}
	v.qmp = monitor{in: bufio.NewScanner(out), out: json.NewEncoder(in)}
	if err := v.qmp.connect(); err != nil {
		return err
	}
	conn, err := listener.Accept()
	if err != nil {
		return err
	}
	v.uart = conn
	v.reader = bufio.NewReader(conn)
	v.stop = context.AfterFunc(ctx, func() { conn.Close() })
	return nil
}

const serialLimit = 64 << 10

func (v *VM) Send(data []byte) error {
	if !v.running || len(data) == 0 || len(data) > serialLimit {
		return errors.New("invalid serial write")
	}
	_, err := v.uart.Write(data)
	return err
}

func (v *VM) Until(marker string) ([]byte, error) {
	if !v.running || len(marker) == 0 || len(marker) > serialLimit {
		return nil, errors.New("invalid serial read")
	}
	needle := []byte(marker)
	var data []byte
	for len(data) < serialLimit {
		b, err := v.reader.ReadByte()
		if err != nil {
			return nil, fmt.Errorf("guest serial: %w", err)
		}
		data = append(data, b)
		if bytes.HasSuffix(data, needle) {
			return data, nil
		}
	}
	return nil, errors.New("guest serial limit reached")
}

func (v *VM) Wait() error {
	return v.cmd.Wait()
}

func (v *VM) Close() {
	if v.uart != nil {
		v.stop()
		v.uart.Close()
	}
	if v.cmd != nil && v.cmd.Process != nil && v.cmd.ProcessState == nil {
		v.cmd.Process.Kill()
		v.cmd.Wait()
	}
	os.RemoveAll(v.dir)
}
