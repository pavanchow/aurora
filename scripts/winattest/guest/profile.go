package guest

import (
	"bytes"
	"crypto/sha256"
	"debug/elf"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
)

const (
	Entry     = 0x40080000
	loadLimit = 0x40000000 + (32 << 20)
)

type Profile struct {
	Kernel, Loads, Config string
	Bytes                 uint64
}

type segment struct {
	address uint64
	data    []byte
}

func digest(data []byte) string {
	hash := sha256.Sum256(data)
	return hex.EncodeToString(hash[:])
}

func segments(image []byte) ([]segment, error) {
	r := bytes.NewReader(image)
	var h elf.Header64
	if binary.Read(r, binary.LittleEndian, &h) != nil ||
		string(h.Ident[:7]) != "\x7fELF\x02\x01\x01" || h.Type != uint16(elf.ET_EXEC) ||
		h.Machine != uint16(elf.EM_AARCH64) || h.Version != 1 || h.Entry != Entry ||
		h.Ehsize != 64 || h.Phoff != 64 || h.Phentsize != 56 || (h.Phnum != 3 && h.Phnum != 4) {
		return nil, errors.New("expected Aurora AArch64 executable")
	}
	var loads []segment
	end := uint64(Entry)
	for i := range h.Phnum {
		var p elf.Prog64
		if err := binary.Read(r, binary.LittleEndian, &p); err != nil {
			return nil, fmt.Errorf("program header %d: %w", i, err)
		}
		if i == 3 {
			if p.Type != uint32(elf.PT_GNU_STACK) || p.Flags != 6 || p.Filesz != 0 || p.Memsz != 0 {
				return nil, errors.New("invalid stack header")
			}
			break
		}
		if p.Type != uint32(elf.PT_LOAD) || p.Flags != [3]uint32{5, 4, 6}[i] ||
			p.Vaddr != p.Paddr || p.Paddr < end || (i == 0 && p.Paddr != Entry) ||
			p.Paddr%4096 != 0 || p.Paddr >= loadLimit || p.Memsz > loadLimit-p.Paddr ||
			p.Filesz == 0 || p.Filesz > p.Memsz || p.Off >= uint64(len(image)) ||
			p.Filesz > uint64(len(image))-p.Off || (p.Align != 4096 && p.Align != 65536) ||
			p.Paddr%p.Align != p.Off%p.Align {
			return nil, fmt.Errorf("invalid PT_LOAD %d", i)
		}
		data := make([]byte, p.Memsz)
		copy(data, image[p.Off:p.Off+p.Filesz])
		loads = append(loads, segment{p.Paddr, data})
		end = p.Paddr + p.Memsz
	}
	return loads, nil
}

func profile(kernel string, loads []segment) Profile {
	var rows [][3]any
	var size uint64
	for _, load := range loads {
		size += uint64(len(load.data))
		rows = append(rows, [3]any{load.address, len(load.data), digest(load.data)})
	}
	encoded, _ := json.Marshal(rows)
	config, _ := json.Marshal(arguments("{port}"))
	return Profile{Kernel: kernel, Loads: digest(encoded), Config: digest(config), Bytes: size}
}

func Inspect(image []byte) (Profile, error) {
	loads, err := segments(image)
	if err != nil {
		return Profile{}, err
	}
	return profile(digest(image), loads), nil
}
