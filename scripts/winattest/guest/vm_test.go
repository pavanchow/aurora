package guest

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"time"
)

func TestQEMU(t *testing.T) {
	path := os.Getenv("AURORA_ELF")
	if path == "" {
		t.Skip("set AURORA_ELF to a default Aurora kernel to run QEMU")
	}
	qemu := os.Getenv("QEMU")
	if qemu == "" {
		qemu = "qemu-system-aarch64"
	}
	image, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	want, err := Inspect(image)
	if err != nil {
		t.Fatal(err)
	}
	start := func(t *testing.T, elf []byte) (*VM, context.CancelFunc) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
		t.Cleanup(cancel)
		v, err := Start(ctx, qemu, elf)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			v.Close()
			if _, err := os.Stat(v.dir); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("guest directory remains after close: %v", err)
			}
		})
		return v, cancel
	}
	t.Run("CancelBlockedReads", func(t *testing.T) {
		v, cancel := start(t, image)
		done := make(chan error, 2)
		go func() { done <- v.qmp.read(&struct{}{}) }()
		go func() {
			_, err := v.reader.ReadByte()
			done <- err
		}()
		time.AfterFunc(20*time.Millisecond, cancel)
		timeout := time.After(5 * time.Second)
		for range 2 {
			select {
			case err := <-done:
				if err == nil {
					t.Fatal("unexpected data before resume")
				}
			case <-timeout:
				t.Fatal("read blocked after cancellation")
			}
		}
	})
	t.Run("ChangedReadOnlyByte", func(t *testing.T) {
		changed := bytes.Clone(image)
		offset := binary.LittleEndian.Uint64(changed[64+56+8:])
		changed[offset] ^= 1
		v, _ := start(t, changed)
		if err := v.Resume(want); err == nil || err.Error() != "guest PT_LOAD measurement differs" {
			t.Fatalf("expected PT_LOAD refusal, got %v", err)
		}
		if err := v.qmp.prelaunch(); err != nil {
			t.Fatal(err)
		}
		t.Log("changed read-only byte refused, still prelaunch")
	})
	t.Run("ChangedConfig", func(t *testing.T) {
		v, _ := start(t, image)
		changed := want
		config, err := json.Marshal(append(arguments("{port}"), "-no-shutdown"))
		if err != nil {
			t.Fatal(err)
		}
		changed.Config = digest(config)
		if err := v.Resume(changed); err == nil || err.Error() != "guest profile differs" {
			t.Fatalf("expected config refusal, got %v", err)
		}
		if err := v.qmp.prelaunch(); err != nil {
			t.Fatal(err)
		}
		t.Log("changed config refused, still prelaunch")
	})
	t.Run("Approved", func(t *testing.T) {
		v, _ := start(t, image)
		if err := v.Measure(want); err != nil {
			t.Fatal(err)
		}
		t.Logf("measured %+v", want)
		if err := v.Resume(want); err != nil {
			t.Fatal(err)
		}
		if _, err := v.Until("aurora> "); err != nil {
			t.Fatal(err)
		}
		for _, step := range [][2]string{
			{"session start\n", "[session] started"},
			{"run sum 100\n", "sum(1..=100) = 5050"},
			{"exit\n", "[shutdown] powering off (exit code 0)"},
		} {
			if err := v.Send([]byte(step[0])); err != nil {
				t.Fatal(err)
			}
			if _, err := v.Until(step[1]); err != nil {
				t.Fatal(err)
			}
		}
		if err := v.Wait(); err != nil {
			t.Fatal(err)
		}
		t.Log("rechecked prelaunch, sum=5050 exit=0")
	})
}

func TestSerialBoundaries(t *testing.T) {
	v := &VM{reader: bufio.NewReaderSize(strings.NewReader("a> b> c"+strings.Repeat("x", serialLimit)), 16)}
	if err := v.Send([]byte("exit\n")); err == nil {
		t.Fatal("allowed input before resume")
	}
	v.running = true
	for _, want := range []string{"a> ", "b> "} {
		if data, err := v.Until("> "); err != nil || string(data) != want {
			t.Fatalf("got %q, %v", data, err)
		}
	}
	if _, err := v.Until("missing"); err == nil {
		t.Fatal("accepted unbounded output")
	}
}

func TestQMPRefusals(t *testing.T) {
	for _, line := range []string{
		`{"return":{"status":"running","running":true},"id":1}`,
		`{"return":{"status":"prelaunch","running":true},"id":1}`,
		`{"return":{"status":"prelaunch"},"id":1}`,
		`{"return":{"status":"prelaunch","running":false},"id":2}`,
		`{"error":{"desc":"failed"},"id":1}`,
		`{"event":"RESUME"}`,
	} {
		q := monitor{in: bufio.NewScanner(strings.NewReader(line)), out: json.NewEncoder(io.Discard)}
		if err := q.prelaunch(); err == nil {
			t.Fatalf("accepted %q", line)
		}
	}
	for _, registers := range []string{"CPU#1 PC=40080000", "CPU#0 PC=40080004", "CPU#0 PC=40080000 PC=40080000"} {
		line := `{"return":"` + registers + `","id":1}`
		q := monitor{in: bufio.NewScanner(strings.NewReader(line)), out: json.NewEncoder(io.Discard)}
		if err := q.checkEntry(); err == nil {
			t.Fatalf("accepted %q", registers)
		}
	}
}
