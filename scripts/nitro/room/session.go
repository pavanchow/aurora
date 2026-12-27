package room

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
)

// Length includes the content only. Empty means withhold.
func Send(w io.Writer, b []byte) error {
	if len(b) > 16416 {
		return errors.New("oversize message")
	}
	buf := binary.BigEndian.AppendUint32(nil, uint32(len(b)))
	buf = append(buf, b...)
	n, err := w.Write(buf)
	if err == nil && n != len(buf) {
		return io.ErrShortWrite
	}
	return err
}

func Receive(r io.Reader, min, max int) ([]byte, error) {
	var h [4]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint32(h[:]))
	if n < min || n > max || max > 16416 {
		return nil, errors.New("unexpected message length")
	}
	b := make([]byte, n)
	_, err := io.ReadFull(r, b)
	return b, err
}

type Attest func(nonce, binding []byte) ([]byte, error)

// Only the measured launcher obtains the key, load profile and exit observation.
func Serve(ctx context.Context, ch io.ReadWriter, qemu, elf string, attest Attest) error {
	nonce, err := Receive(ch, 32, 32)
	if err != nil {
		return err
	}
	r, err := Launch(ctx, qemu, elf)
	if err != nil {
		return err
	}
	defer r.VM.Close()
	start := Bind("start", r.Profile, nonce, r.Key)
	doc, err := attest(nonce, start)
	if err != nil {
		return err
	}
	if err = Send(ch, append(append([]byte(nil), r.Key...), doc...)); err != nil {
		return err
	}
	ctxHash := Bind("envelope", start, doc)
	box, err := Receive(ch, 0, 80)
	if err != nil {
		return err
	}
	proof, err := r.Finish(ctxHash, box)
	if err != nil {
		return err
	}
	end := Bind("exit", ctxHash, box, proof)
	doc, err = attest(nonce, end)
	if err != nil {
		return err
	}
	if err = Send(ch, proof); err != nil {
		return err
	}
	return Send(ch, doc)
}
