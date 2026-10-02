package fact

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Parse reads JSONL facts from r: one JSON object per line, blank lines
// skipped. Every line that fails to decode or to Validate becomes a LineError
// and parsing continues with the next line, so the returned Errors names
// every bad line in the input. The returned facts are exactly the lines that
// passed, in input order, and every one of them satisfies Validate.
//
// The error is nil when no line failed, and otherwise an Errors value. When
// MaxErrors line errors have accumulated, Parse stops reading and appends a
// final LineError wrapping ErrTooManyErrors.
//
// Parse also rejects, per line: invalid UTF-8, duplicate object keys at any
// depth, unknown fields, trailing data after the object, lines longer than
// MaxLineBytes, and an id already seen on an earlier line.
func Parse(r io.Reader) ([]Fact, error) {
	br := bufio.NewReaderSize(r, 64<<10)
	seen := make(map[string]int)
	var (
		facts []Fact
		errs  Errors
	)
	for line := 1; ; line++ {
		data, tooLong, rerr := readLine(br)
		if rerr != nil && !errors.Is(rerr, io.EOF) {
			errs = append(errs, &LineError{Line: line, Err: fmt.Errorf("read: %w", rerr)})
			break
		}
		eof := errors.Is(rerr, io.EOF)
		if eof && len(data) == 0 && !tooLong {
			break
		}
		if !tooLong && len(bytes.TrimSpace(data)) == 0 {
			if eof {
				break
			}
			continue
		}
		f, perr := parseLine(data, tooLong)
		if perr == nil {
			if first, dup := seen[f.ID]; dup {
				perr = fmt.Errorf("id: duplicate of line %d", first)
			} else {
				seen[f.ID] = line
				facts = append(facts, f)
			}
		}
		if perr != nil {
			errs = append(errs, &LineError{Line: line, Err: perr})
			if len(errs) >= MaxErrors {
				errs = append(errs, &LineError{Line: line, Err: ErrTooManyErrors})
				break
			}
		}
		if eof {
			break
		}
	}
	if len(errs) == 0 {
		return facts, nil
	}
	return facts, errs
}

// readLine returns the next line without its trailing newline. A line longer
// than MaxLineBytes is discarded and reported with tooLong set. err is io.EOF
// once the input is exhausted; a final line with no trailing newline is
// returned together with io.EOF.
func readLine(br *bufio.Reader) (line []byte, tooLong bool, err error) {
	var buf []byte
	for {
		chunk, rerr := br.ReadSlice('\n')
		if !tooLong {
			buf = append(buf, chunk...)
			if len(buf) > MaxLineBytes+1 {
				tooLong = true
				buf = nil
			}
		}
		if errors.Is(rerr, bufio.ErrBufferFull) {
			continue
		}
		if rerr != nil && !errors.Is(rerr, io.EOF) {
			return nil, false, rerr
		}
		if !tooLong {
			buf = bytes.TrimSuffix(buf, []byte{'\n'})
			if len(buf) > MaxLineBytes {
				tooLong = true
				buf = nil
			}
		}
		return buf, tooLong, rerr
	}
}

// parseLine decodes and validates one non-blank line.
func parseLine(data []byte, tooLong bool) (Fact, error) {
	if tooLong {
		return Fact{}, fmt.Errorf("line exceeds %d bytes", MaxLineBytes)
	}
	if !utf8.Valid(data) {
		return Fact{}, errors.New("invalid UTF-8")
	}
	if err := checkDuplicateKeys(data); err != nil {
		return Fact{}, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var f Fact
	if err := dec.Decode(&f); err != nil {
		return Fact{}, decodeError(err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return Fact{}, errors.New("trailing data after the fact object")
	}
	if err := Validate(&f); err != nil {
		return Fact{}, err
	}
	return f, nil
}

// decodeError rewrites an encoding/json error so that it names the field in
// schema terms and never echoes more than one character of the input.
func decodeError(err error) error {
	var syn *json.SyntaxError
	if errors.As(err, &syn) {
		return fmt.Errorf("invalid JSON at byte %d: %s", syn.Offset, syn.Error())
	}
	var typ *json.UnmarshalTypeError
	if errors.As(err, &typ) {
		field := typ.Field
		if field == "" {
			field = "fact"
		}
		return fmt.Errorf("%s: expected %s, got JSON %s", field, jsonKind(typ.Type), typ.Value)
	}
	msg := err.Error()
	if key, ok := strings.CutPrefix(msg, "json: unknown field "); ok {
		return fmt.Errorf("unknown field %s", quote(strings.Trim(key, `"`)))
	}
	return fmt.Errorf("invalid JSON: %s", strings.TrimPrefix(msg, "json: "))
}

// jsonKind names the JSON kind a Go type decodes from.
func jsonKind(t reflect.Type) string {
	if t == nil {
		return "value"
	}
	switch t.Kind() {
	case reflect.Struct, reflect.Map:
		return "object"
	case reflect.String:
		return "string"
	case reflect.Bool:
		return "boolean"
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64,
		reflect.Float32, reflect.Float64:
		return "number"
	case reflect.Slice, reflect.Array:
		return "array"
	default:
		return t.String()
	}
}

// checkDuplicateKeys walks the token stream of one JSON value and reports the
// first object key that repeats within the same object, at any depth.
// encoding/json keeps the last of duplicate keys silently, which is the wrong
// behavior for evidence that a reviewer reads in plaintext. Syntax errors are
// left for the real decode to report.
func checkDuplicateKeys(data []byte) error {
	type frame struct {
		object    bool
		keys      map[string]struct{}
		expectKey bool
		path      string
		key       string
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	var stack []*frame
	for {
		tok, err := dec.Token()
		if err != nil {
			return nil //nolint:nilerr // syntax errors are the real decode's to report; this pass only finds duplicate keys
		}
		if d, ok := tok.(json.Delim); ok {
			switch d {
			case '{', '[':
				path := ""
				if n := len(stack); n > 0 {
					parent := stack[n-1]
					path = parent.path
					if parent.object {
						path = joinPath(parent.path, parent.key)
					}
				}
				stack = append(stack, &frame{
					object:    d == '{',
					keys:      map[string]struct{}{},
					expectKey: d == '{',
					path:      path,
				})
			case '}', ']':
				if len(stack) > 0 {
					stack = stack[:len(stack)-1]
				}
				if n := len(stack); n > 0 && stack[n-1].object {
					stack[n-1].expectKey = true
				}
			}
			continue
		}
		n := len(stack)
		if n == 0 || !stack[n-1].object {
			continue
		}
		top := stack[n-1]
		if !top.expectKey {
			top.expectKey = true
			continue
		}
		key, _ := tok.(string)
		if _, dup := top.keys[key]; dup {
			if top.path == "" {
				return fmt.Errorf("duplicate key %s", quote(key))
			}
			return fmt.Errorf("duplicate key %s in %s", quote(key), top.path)
		}
		top.keys[key] = struct{}{}
		top.key = key
		top.expectKey = false
	}
}

func joinPath(base, key string) string {
	if base == "" {
		return key
	}
	return base + "." + key
}

// quote renders a string for an error message: truncated to 64 bytes on a
// rune boundary and Go-quoted so control characters cannot reach a terminal.
func quote(s string) string {
	return strconv.Quote(truncate(s, 64))
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := n
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "..."
}
