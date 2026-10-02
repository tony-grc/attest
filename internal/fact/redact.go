package fact

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"
	"strings"
)

// Redacted is the marker that replaces every occurrence of a known secret.
const Redacted = "[REDACTED]"

// Redactor removes known secret values from text, facts and errors. It is
// built from the values themselves, which collectors hold because they read
// credentials from the environment (SPEC.md, principle 5). It does not guess:
// a value it was not given is not a secret to it.
//
// A nil *Redactor is valid and redacts nothing.
type Redactor struct {
	secrets []string
}

// NewRedactor returns a Redactor for the given secret values. Empty strings
// are ignored and duplicates collapsed. Longer secrets are replaced before
// shorter ones so that a secret containing another is removed whole.
func NewRedactor(secrets ...string) *Redactor {
	r := &Redactor{}
	uniq := make(map[string]struct{}, len(secrets))
	for _, s := range secrets {
		if s == "" {
			continue
		}
		if _, dup := uniq[s]; dup {
			continue
		}
		uniq[s] = struct{}{}
		r.secrets = append(r.secrets, s)
	}
	slices.SortFunc(r.secrets, func(a, b string) int {
		if d := len(b) - len(a); d != 0 {
			return d
		}
		return strings.Compare(a, b)
	})
	return r
}

// Redact replaces every occurrence of every known secret in s with Redacted.
// The result never contains a known secret: if replacement leaves one behind
// (a secret formed across a replacement boundary), the whole string becomes
// Redacted, and if a secret is itself a substring of Redacted, the result is
// empty.
func (r *Redactor) Redact(s string) string {
	if r == nil || len(r.secrets) == 0 {
		return s
	}
	out := s
	for _, sec := range r.secrets {
		out = strings.ReplaceAll(out, sec, Redacted)
	}
	if r.contains(out) {
		out = Redacted
	}
	if r.contains(out) {
		out = ""
	}
	return out
}

// RedactFact returns a copy of f with every string field redacted, including
// strings and object keys inside value. Numbers and booleans are left as they
// are; Write catches a secret that survives in one of those.
func (r *Redactor) RedactFact(f Fact) Fact {
	if r == nil || len(r.secrets) == 0 {
		return f
	}
	f.ID = r.Redact(f.ID)
	f.Class = Class(r.Redact(string(f.Class)))
	f.ObservedAt = r.Redact(f.ObservedAt)
	f.Collector.Name = r.Redact(f.Collector.Name)
	f.Collector.Version = r.Redact(f.Collector.Version)
	f.Subject.Type = r.Redact(f.Subject.Type)
	f.Subject.Identifier = r.Redact(f.Subject.Identifier)
	f.Predicate = r.Redact(f.Predicate)
	f.Value = r.redactValue(f.Value)
	f.Source.Method = Method(r.Redact(string(f.Source.Method)))
	f.Source.Detail = r.Redact(f.Source.Detail)
	f.ScopeRef = r.Redact(f.ScopeRef)
	return f
}

// RedactError returns an error whose message is the redacted message of err.
// The result deliberately does not unwrap to err: an unwrapped chain would
// carry the unredacted text. Inspect error types before redacting for output.
func (r *Redactor) RedactError(err error) error {
	if err == nil || r == nil || len(r.secrets) == 0 {
		return err
	}
	return errors.New(r.Redact(err.Error()))
}

func (r *Redactor) contains(s string) bool {
	if r == nil {
		return false
	}
	for _, sec := range r.secrets {
		if strings.Contains(s, sec) {
			return true
		}
	}
	return false
}

// redactValue redacts strings and keys inside a JSON value. A value that is
// not valid JSON is redacted as text, so the secret is gone either way.
func (r *Redactor) redactValue(raw json.RawMessage) json.RawMessage {
	if len(raw) == 0 {
		return raw
	}
	v, err := decodeValue(raw)
	if err != nil {
		return json.RawMessage(r.Redact(string(raw)))
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(r.walk(v)); err != nil {
		return json.RawMessage(r.Redact(string(raw)))
	}
	return json.RawMessage(bytes.TrimSuffix(buf.Bytes(), []byte{'\n'}))
}

// walk redacts strings in a decoded JSON value. Object keys are visited in
// sorted order so that two keys collapsing to the same redacted key resolve
// deterministically (the later key wins).
func (r *Redactor) walk(v any) any {
	switch x := v.(type) {
	case string:
		return r.Redact(x)
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		out := make(map[string]any, len(x))
		for _, k := range keys {
			out[r.Redact(k)] = r.walk(x[k])
		}
		return out
	case []any:
		for i := range x {
			x[i] = r.walk(x[i])
		}
		return x
	default:
		return v
	}
}
