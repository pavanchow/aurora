package guest

import (
	"debug/elf"
	"encoding/binary"
	"testing"
)

// Same ELF and expected SHA-256 values as the Python measured launch fixture.
func fixture(t *testing.T) []byte {
	t.Helper()
	image := make([]byte, 4*4096)
	h := elf.Header64{Type: 2, Machine: 183, Version: 1, Entry: Entry,
		Phoff: 64, Ehsize: 64, Phentsize: 56, Phnum: 3}
	copy(h.Ident[:], "\x7fELF\x02\x01\x01")
	if _, err := binary.Encode(image, binary.LittleEndian, h); err != nil {
		t.Fatal(err)
	}
	for i, flags := range []uint32{5, 4, 6} {
		addr := uint64(Entry + i*4096)
		p := elf.Prog64{Type: 1, Flags: flags, Off: uint64((i + 1) * 4096), Vaddr: addr, Paddr: addr,
			Filesz: 1, Memsz: 4096, Align: 4096}
		if _, err := binary.Encode(image[64+i*56:], binary.LittleEndian, p); err != nil {
			t.Fatal(err)
		}
		image[p.Off] = byte(10 + i)
	}
	return image
}

func TestPythonProfile(t *testing.T) {
	image := fixture(t)
	want := Profile{
		Kernel: "78081aac787cec85bf79da21feb405abfe9fa8bdd2869f08046667fac03268c4",
		Loads:  "a62ce5da901fde3ae82cbe4e6f82b4c54159398a190900a31ef715ea63f608bb",
		Config: "444a4fa6b8bb2b41ae190214d816a214482bb682fc18f7095da6ec492ab4aee8",
		Bytes:  3 * 4096,
	}
	if got, err := Inspect(image); err != nil || got != want {
		t.Fatalf("profile %+v, %v", got, err)
	}
	image[56] = 4
	stack := image[64+3*56:]
	binary.LittleEndian.PutUint32(stack, uint32(elf.PT_GNU_STACK))
	stack[4] = 6
	if got, err := Inspect(image); err != nil || got.Loads != want.Loads || got.Kernel == want.Kernel {
		t.Fatalf("stack header profile %+v, %v", got, err)
	}
	stack[4] |= 1
	if _, err := Inspect(image); err == nil {
		t.Fatal("accepted executable stack")
	}
}

func TestMissingELF(t *testing.T) {
	if _, err := Inspect(nil); err == nil {
		t.Fatal("inspected empty image")
	}
	if v, err := Start(t.Context(), "", nil); v != nil || err == nil || err.Error() != "expected Aurora AArch64 executable" {
		t.Fatalf("expected ELF refusal before QEMU lookup, got %v", err)
	}
}

func TestMalformedELF(t *testing.T) {
	for _, n := range []int{0, 63, 200, 3 * 4096} {
		if _, err := Inspect(fixture(t)[:n]); err == nil {
			t.Fatalf("accepted %d bytes", n)
		}
	}
	for _, offset := range []int{4, 18, 24, 32, 52, 54, 56, 64, 68, 72, 80, 88, 96, 112, 68 + 56, 68 + 112} {
		image := fixture(t)
		image[offset] ^= 1
		if _, err := Inspect(image); err == nil {
			t.Fatalf("accepted changed byte at %d", offset)
		}
	}
	for _, offset := range []int{72, 96, 104} {
		image := fixture(t)
		binary.LittleEndian.PutUint64(image[offset:], ^uint64(0)-4095)
		if _, err := Inspect(image); err == nil {
			t.Fatalf("accepted overflow at %d", offset)
		}
	}
	image := fixture(t)
	binary.LittleEndian.PutUint64(image[80+56:], Entry)
	binary.LittleEndian.PutUint64(image[88+56:], Entry)
	if _, err := Inspect(image); err == nil {
		t.Fatal("accepted overlapping loads")
	}
}
