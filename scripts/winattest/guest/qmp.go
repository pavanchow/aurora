package guest

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
)

type monitor struct {
	in  *bufio.Scanner
	out *json.Encoder
	id  int
}

func (m *monitor) read(dst any) error {
	if !m.in.Scan() {
		if err := m.in.Err(); err != nil {
			return err
		}
		return io.ErrUnexpectedEOF
	}
	return json.Unmarshal(m.in.Bytes(), dst)
}

func (m *monitor) connect() error {
	var hello struct{ QMP *struct{} }
	if err := m.read(&hello); err != nil {
		return fmt.Errorf("QMP greeting: %w", err)
	}
	if hello.QMP == nil {
		return errors.New("missing QMP greeting")
	}
	return m.command("qmp_capabilities", nil, nil)
}

func (m *monitor) command(name string, args map[string]any, result any) error {
	m.id++
	request := map[string]any{"execute": name, "id": m.id}
	if args != nil {
		request["arguments"] = args
	}
	if err := m.out.Encode(request); err != nil {
		return err
	}
	for {
		var response struct {
			ID     int
			Event  string
			Return json.RawMessage
			Error  *struct{ Desc string }
		}
		if err := m.read(&response); err != nil {
			return fmt.Errorf("QMP %s: %w", name, err)
		}
		if response.Error != nil {
			return fmt.Errorf("QMP %s: %s", name, response.Error.Desc)
		}
		if name == "cont" && response.Event == "RESUME" {
			continue
		}
		if response.Event != "" || response.ID != m.id || len(response.Return) == 0 ||
			bytes.Equal(response.Return, []byte("null")) {
			return fmt.Errorf("unexpected QMP reply to %s", name)
		}
		if result == nil {
			result = &struct{}{}
		}
		return json.Unmarshal(response.Return, result)
	}
}

func (m *monitor) prelaunch() error {
	var state struct {
		Status  string
		Running *bool
	}
	if err := m.command("query-status", nil, &state); err != nil {
		return err
	}
	if state.Status != "prelaunch" || state.Running == nil || *state.Running {
		return errors.New("guest is not paused at prelaunch")
	}
	return nil
}

var cpuPattern = regexp.MustCompile(`\bCPU\s*#(\d+)\b`)
var pcPattern = regexp.MustCompile(`\bPC=([0-9a-fA-F]+)\b`)

func (m *monitor) checkEntry() error {
	var registers string
	args := map[string]any{"command-line": "info registers", "cpu-index": 0}
	if err := m.command("human-monitor-command", args, &registers); err != nil {
		return err
	}
	cpu := cpuPattern.FindAllStringSubmatch(registers, 2)
	pc := pcPattern.FindAllStringSubmatch(registers, 2)
	if len(cpu) != 1 || cpu[0][1] != "0" || len(pc) != 1 {
		return errors.New("missing or ambiguous CPU 0 entry")
	}
	if address, err := strconv.ParseUint(pc[0][1], 16, 64); err != nil || address != Entry {
		return errors.New("unexpected guest entry point")
	}
	return nil
}

func (v *VM) snapshot(load segment) (segment, error) {
	const file = "range.bin"
	args := map[string]any{"val": load.address, "size": len(load.data), "filename": file}
	if err := v.qmp.command("pmemsave", args, nil); err != nil {
		return segment{}, err
	}
	path := filepath.Join(v.dir, file)
	f, err := os.Open(path)
	if err != nil {
		return segment{}, err
	}
	data, err := io.ReadAll(io.LimitReader(f, int64(len(load.data))+1))
	f.Close()
	if err != nil {
		return segment{}, err
	}
	if err := os.Remove(path); err != nil {
		return segment{}, err
	}
	if !bytes.Equal(data, load.data) {
		return segment{}, fmt.Errorf("guest bytes differ at PT_LOAD %#x", load.address)
	}
	return segment{load.address, data}, nil
}

func (v *VM) Measure(expected Profile) error {
	if err := v.qmp.prelaunch(); err != nil {
		return err
	}
	if err := v.qmp.checkEntry(); err != nil {
		return err
	}
	var actual []segment
	for _, load := range v.loads {
		readback, err := v.snapshot(load)
		if err != nil {
			return err
		}
		actual = append(actual, readback)
	}
	measured := profile(v.kernel, actual)
	if measured.Loads != expected.Loads {
		return errors.New("guest PT_LOAD measurement differs")
	}
	if measured != expected {
		return errors.New("guest profile differs")
	}
	return v.qmp.prelaunch()
}

func (v *VM) Resume(expected Profile) error {
	if err := v.Measure(expected); err != nil {
		return err
	}
	if err := v.qmp.command("cont", nil, nil); err != nil {
		return err
	}
	v.running = true
	return nil
}
