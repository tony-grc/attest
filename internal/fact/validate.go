package fact

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// timestampLayout is the one accepted spelling of observed_at. The trailing
// Z is a literal in this layout, so time.Parse returns UTC and rejects any
// numeric offset.
const timestampLayout = "2006-01-02T15:04:05Z"

var (
	errTimestamp   = errors.New("must be an RFC3339 UTC timestamp of the form YYYY-MM-DDTHH:MM:SSZ")
	errUUIDShape   = errors.New(`must be "f-" followed by a lowercase canonical UUID (8-4-4-4-12 hex digits)`)
	errUUIDVersion = errors.New("must be a UUID version 7 (third group starts with 7)")
	errUUIDVariant = errors.New("must be a UUID with the RFC 9562 variant (fourth group starts with 8, 9, a or b)")
)

// ParseTimestamp parses an observed_at value. Exactly one form is accepted,
// YYYY-MM-DDTHH:MM:SSZ: whole seconds, UTC, the Z designator. Fractional
// seconds and numeric offsets are rejected so that every instant has one
// spelling and re-serialization is byte-stable.
func ParseTimestamp(s string) (time.Time, error) {
	if len(s) != len(timestampLayout) {
		return time.Time{}, errTimestamp
	}
	t, err := time.Parse(timestampLayout, s)
	if err != nil {
		return time.Time{}, errTimestamp
	}
	return t.UTC(), nil
}

// ValidateText checks a free-text field the way every text field in a fact is
// checked: non-empty, at most maxBytes, valid UTF-8, no control characters and
// no leading or trailing whitespace. It is exported so that text fields in
// other schemas, such as a scope grant's consent_ref, hold to the same rules
// rather than growing a second definition of well-formed text.
func ValidateText(s string, maxBytes int) error {
	return validateText(s, maxBytes)
}

// ValidateRef checks the shape shared by scope grant ids and scope_ref: 1 to
// MaxNameBytes bytes of ASCII letters, digits, '.', '_' and '-', starting with
// a letter or digit.
func ValidateRef(s string) error {
	if s == "" {
		return errors.New("must not be empty")
	}
	if len(s) > MaxNameBytes {
		return fmt.Errorf("exceeds %d bytes", MaxNameBytes)
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if isASCIIAlnum(c) {
			continue
		}
		if i > 0 && (c == '.' || c == '_' || c == '-') {
			continue
		}
		return errors.New("must be ASCII letters, digits, '.', '_' or '-', starting with a letter or digit")
	}
	return nil
}

// Validate checks the subject's fields. Field names in the returned
// FieldErrors are relative to the subject: "type" and "identifier".
func (s Subject) Validate() error {
	var errs FieldErrors
	if err := validateName(s.Type); err != nil {
		errs = append(errs, FieldError{Field: "type", Reason: err.Error()})
	}
	if err := validateText(s.Identifier, MaxIdentifierBytes); err != nil {
		errs = append(errs, FieldError{Field: "identifier", Reason: err.Error()})
	}
	if len(errs) == 0 {
		return nil
	}
	return errs
}

// Validate checks every field of f against the schema and reports every
// failure at once as a FieldErrors, in schema order. A nil error means the
// fact is well-formed: id, class, timestamp, registry predicate, value shape
// and registry type, source method, and the text limits all hold.
func Validate(f *Fact) error {
	if f == nil {
		return FieldErrors{{Field: "fact", Reason: "is nil"}}
	}
	var errs FieldErrors
	add := func(field string, err error) {
		if err != nil {
			errs = append(errs, FieldError{Field: field, Reason: err.Error()})
		}
	}
	add("id", validateID(f.ID))
	add("class", validateClass(f.Class))
	_, tsErr := ParseTimestamp(f.ObservedAt)
	add("observed_at", tsErr)
	add("collector.name", validateName(f.Collector.Name))
	add("collector.version", validateText(f.Collector.Version, MaxVersionBytes))
	var subjectErrs FieldErrors
	if err := f.Subject.Validate(); errors.As(err, &subjectErrs) {
		for _, e := range subjectErrs {
			errs = append(errs, FieldError{Field: "subject." + e.Field, Reason: e.Reason})
		}
	}
	pred, known := LookupPredicate(f.Predicate)
	if !known {
		add("predicate", fmt.Errorf("%s is not in the registry", quote(f.Predicate)))
	}
	add("value", validateValue(f.Value, pred, known))
	add("source.method", validateMethod(f.Source.Method))
	add("source.detail", validateText(f.Source.Detail, MaxDetailBytes))
	add("scope_ref", ValidateRef(f.ScopeRef))
	if len(errs) == 0 {
		return nil
	}
	return errs
}

func validateID(id string) error {
	const uuidLen = 36
	u, ok := strings.CutPrefix(id, "f-")
	if !ok {
		return errors.New(`must start with "f-"`)
	}
	if len(u) != uuidLen {
		return errUUIDShape
	}
	for i := 0; i < uuidLen; i++ {
		c := u[i]
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return errUUIDShape
			}
		case 14:
			if c != '7' {
				return errUUIDVersion
			}
		case 19:
			if c != '8' && c != '9' && c != 'a' && c != 'b' {
				return errUUIDVariant
			}
		default:
			if !isLowerHex(c) {
				return errUUIDShape
			}
		}
	}
	return nil
}

func validateClass(c Class) error {
	if c == ClassObservation {
		return nil
	}
	return fmt.Errorf("%s is not an accepted class; v0.1 accepts only %q", quote(string(c)), ClassObservation)
}

func validateMethod(m Method) error {
	switch m {
	case MethodCommand, MethodAPI:
		return nil
	default:
		return fmt.Errorf("%s is not an accepted method; accepted: %q, %q", quote(string(m)), MethodCommand, MethodAPI)
	}
}

// validateName checks a lowercase identifier such as collector.name or
// subject.type: [a-z][a-z0-9_-]*, at most MaxNameBytes.
func validateName(s string) error {
	if s == "" {
		return errors.New("must not be empty")
	}
	if len(s) > MaxNameBytes {
		return fmt.Errorf("exceeds %d bytes", MaxNameBytes)
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' {
			continue
		}
		if i > 0 && ((c >= '0' && c <= '9') || c == '_' || c == '-') {
			continue
		}
		return errors.New("must be lowercase ASCII letters, digits, '_' or '-', starting with a letter")
	}
	return nil
}

// validateText checks a free-text field: non-empty, at most max bytes, valid
// UTF-8, no control characters, no leading or trailing whitespace.
func validateText(s string, maxBytes int) error {
	if s == "" {
		return errors.New("must not be empty")
	}
	if len(s) > maxBytes {
		return fmt.Errorf("exceeds %d bytes", maxBytes)
	}
	if !utf8.ValidString(s) {
		return errors.New("is not valid UTF-8")
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return errors.New("contains control characters")
		}
	}
	first, _ := utf8.DecodeRuneInString(s)
	last, _ := utf8.DecodeLastRuneInString(s)
	if unicode.IsSpace(first) || unicode.IsSpace(last) {
		return errors.New("has leading or trailing whitespace")
	}
	return nil
}

// validateValue checks that raw is a JSON scalar or a small object, within
// the value limits, and that it matches the registry type of pred when the
// predicate is known. The messages never echo the value.
func validateValue(raw json.RawMessage, pred Predicate, known bool) error {
	if len(raw) == 0 {
		return errors.New("missing")
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, raw); err != nil {
		return errors.New("is not valid JSON")
	}
	if compact.Len() > MaxValueBytes {
		return fmt.Errorf("exceeds %d bytes", MaxValueBytes)
	}
	v, err := decodeValue(compact.Bytes())
	if err != nil {
		return err
	}
	if err := checkShape(v); err != nil {
		return err
	}
	if !known {
		return nil
	}
	return checkType(v, pred)
}

// decodeValue decodes one JSON value with numbers kept as json.Number.
func decodeValue(b []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, errors.New("is not valid JSON")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("has trailing data")
	}
	return v, nil
}

func checkShape(v any) error {
	switch x := v.(type) {
	case string, bool, json.Number:
		return nil
	case map[string]any:
		members := 0
		return checkObject(x, 1, &members)
	case nil:
		return errors.New("null is not allowed")
	case []any:
		return errors.New("arrays are not allowed")
	default:
		return fmt.Errorf("unsupported JSON kind %s", kindOf(v))
	}
}

func checkObject(m map[string]any, depth int, members *int) error {
	if depth > MaxValueDepth {
		return fmt.Errorf("objects nest deeper than %d levels", MaxValueDepth)
	}
	if len(m) == 0 {
		return errors.New("empty object is not allowed")
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		*members++
		if *members > MaxValueMembers {
			return fmt.Errorf("has more than %d members", MaxValueMembers)
		}
		if k == "" {
			return errors.New("object keys must not be empty")
		}
		switch x := m[k].(type) {
		case string, bool, json.Number:
		case map[string]any:
			if err := checkObject(x, depth+1, members); err != nil {
				return err
			}
		case nil:
			return errors.New("object members must not be null")
		case []any:
			return errors.New("object members must not be arrays")
		default:
			return fmt.Errorf("unsupported JSON kind %s", kindOf(x))
		}
	}
	return nil
}

func checkType(v any, pred Predicate) error {
	want := pred.Type
	switch want {
	case TypeBoolean:
		if _, ok := v.(bool); ok {
			return nil
		}
	case TypeInteger:
		n, ok := v.(json.Number)
		if !ok {
			break
		}
		if _, err := strconv.ParseInt(string(n), 10, 64); err != nil {
			return fmt.Errorf("predicate %s expects an integer, got a number that is not a 64-bit integer", pred.Name)
		}
		return nil
	case TypeString:
		if _, ok := v.(string); ok {
			return nil
		}
	case TypeObject:
		if _, ok := v.(map[string]any); ok {
			return nil
		}
	default:
		return fmt.Errorf("registry type %q for predicate %s is unknown", want, pred.Name)
	}
	return fmt.Errorf("predicate %s expects %s, got %s", pred.Name, article(string(want)), kindOf(v))
}

// kindOf names the JSON kind of a decoded value.
func kindOf(v any) string {
	switch v.(type) {
	case nil:
		return "null"
	case bool:
		return "boolean"
	case json.Number:
		return "number"
	case string:
		return "string"
	case map[string]any:
		return "object"
	case []any:
		return "array"
	default:
		return "unknown"
	}
}

func article(noun string) string {
	switch noun {
	case "integer", "object":
		return "an " + noun
	default:
		return "a " + noun
	}
}

func isASCIIAlnum(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

func isLowerHex(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')
}
