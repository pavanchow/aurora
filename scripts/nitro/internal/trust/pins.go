package trust

import (
	"bytes"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"

	"aurora.local/winattest/guest"
)

type Pins map[int][]byte

func Profile(path string) (guest.Profile, error) {
	image, err := os.ReadFile(path)
	if err != nil {
		return guest.Profile{}, err
	}
	return guest.Inspect(image)
}

func Encode(p Pins) []byte {
	out := make(map[string]string)
	for i, v := range p {
		out[fmt.Sprintf("PCR%d", i)] = hex.EncodeToString(v)
	}
	b, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		panic(err)
	}
	return append(b, '\n')
}

func Read(path string, fields ...int) (Pins, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var src map[string]string
	if json.Unmarshal(b, &src) != nil {
		return nil, errors.New("invalid local PCR policy")
	}
	p := Pins{}
	for _, i := range fields {
		v, err := hex.DecodeString(src[fmt.Sprintf("PCR%d", i)])
		if err != nil || len(v) != 48 {
			return nil, fmt.Errorf("invalid expected PCR%d", i)
		}
		p[i] = v
	}
	if !bytes.Equal(b, Encode(p)) {
		return nil, errors.New("unexpected PCR fields or noncanonical encoding")
	}
	return p, nil
}

func NewFile(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	return errors.Join(err, f.Close())
}

var instance = regexp.MustCompile("^i-[a-f0-9]{17}$")

func Instance(s string) bool { return instance.MatchString(s) }

func Parent(id string) ([]byte, error) {
	if !Instance(id) {
		return nil, errors.New("invalid parent instance identifier")
	}
	p := sha512.Sum384(append(make([]byte, 48), id...))
	return p[:], nil
}
