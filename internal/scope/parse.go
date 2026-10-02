package scope

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

// Parse reads one scope.yaml document from r and validates it. Unknown
// fields, duplicate keys, values of the wrong type, a second document, an
// empty file, invalid UTF-8 and input over MaxBytes are all errors. The
// returned Scope satisfies Validate.
func Parse(r io.Reader) (s *Scope, err error) {
	data, err := io.ReadAll(io.LimitReader(r, MaxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("scope: read: %w", err)
	}
	if len(data) > MaxBytes {
		return nil, fmt.Errorf("scope: file exceeds %d bytes", MaxBytes)
	}
	if !utf8.Valid(data) {
		return nil, errors.New("scope: file is not valid UTF-8")
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, errors.New("scope: file is empty")
	}
	// yaml.v3 is third-party code fed hostile input by the fuzz target. A
	// panic inside it must surface as an error, not take the process down.
	defer func() {
		if rec := recover(); rec != nil {
			s = nil
			err = fmt.Errorf("scope: parser failure: %v", rec)
		}
	}()
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var sc Scope
	if err := dec.Decode(&sc); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("scope: file holds no document")
		}
		return nil, fmt.Errorf("scope: parse: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("scope: file holds more than one YAML document; scope.yaml is exactly one")
	}
	if err := sc.Validate(); err != nil {
		return nil, err
	}
	return &sc, nil
}
