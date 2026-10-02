package fact

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// ErrSecretInFact is returned by Write when a fact still contains a secret
// known to the Redactor after redaction, which can happen when the secret is
// a number or a boolean rather than text. Nothing is written for that fact.
var ErrSecretInFact = errors.New("contains a known secret after redaction; refusing to write")

// Write encodes facts as canonical JSONL: one fact per line, compact JSON,
// keys sorted at every level, no HTML escaping, newline terminated. Each fact
// is passed through r (nil means no secrets are known), validated, and
// checked once more for any known secret. Every fact is encoded before any
// byte is written, so a failure (returned with the fact's index) leaves w
// untouched.
//
// Write is the only path from Fact to bytes, which is what lets a test prove
// that a known credential never reaches an output file.
func Write(w io.Writer, facts []Fact, r *Redactor) error {
	lines := make([][]byte, 0, len(facts))
	for i := range facts {
		line, err := encodeRedacted(&facts[i], r)
		if err != nil {
			return fmt.Errorf("fact %d: %w", i, err)
		}
		lines = append(lines, line)
	}
	bw := bufio.NewWriter(w)
	for _, line := range lines {
		if _, err := bw.Write(line); err != nil {
			return fmt.Errorf("write: %w", err)
		}
	}
	if err := bw.Flush(); err != nil {
		return fmt.Errorf("write: %w", err)
	}
	return nil
}

func encodeRedacted(f *Fact, r *Redactor) ([]byte, error) {
	rf := r.RedactFact(*f)
	if err := Validate(&rf); err != nil {
		return nil, err
	}
	line, err := encode(&rf)
	if err != nil {
		return nil, err
	}
	if r.contains(string(line)) {
		return nil, ErrSecretInFact
	}
	return line, nil
}

// encode produces the canonical line for a validated fact. The struct is
// marshaled, then re-encoded through a generic value so that object keys are
// sorted at every level, including inside value. Numbers survive as their
// original literals.
func encode(f *Fact) ([]byte, error) {
	b, err := json.Marshal(f)
	if err != nil {
		return nil, fmt.Errorf("encode: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, fmt.Errorf("encode: %w", err)
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, fmt.Errorf("encode: %w", err)
	}
	return buf.Bytes(), nil
}
