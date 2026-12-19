// Package limits bounds mesh objects and portable inputs before use.
package limits

import (
	"errors"
	"fmt"
	"io"
	"os"
)

type File struct {
	Object string
	Max    int
	cause  error
}

var (
	CertificateFile    = File{Object: "certificate or CSR", Max: 4 << 20}
	KeyFile            = File{Object: "private key", Max: 64 << 10}
	Profile            = File{Object: "deployment", Max: 2 << 20, cause: ErrProfileTooLarge}
	Backup             = File{Object: "issuer backup", Max: 64 << 20}
	ErrProfileTooLarge = errors.New("deployment exceeds 2 MiB")
)

type Error struct {
	Object        string
	Actual, Limit int
	Cause         error
}

func (e *Error) Error() string {
	return fmt.Sprintf("%s exceeds limit (%d > %d)", e.Object, e.Actual, e.Limit)
}

func (e *Error) Unwrap() error { return e.Cause }

func (f File) Check(size int) error {
	if size > f.Max {
		return &Error{Object: f.Object, Actual: size, Limit: f.Max, Cause: f.cause}
	}
	return nil
}

func (f File) Read(r io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, int64(f.Max)+1))
	if err == nil {
		err = f.Check(len(data))
	}
	if err != nil {
		clear(data)
		return nil, err
	}
	return data, nil
}

func (f File) ReadFile(path string) ([]byte, error) {
	input, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = input.Close() }()
	return f.Read(input)
}
