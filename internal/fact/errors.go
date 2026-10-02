package fact

import (
	"errors"
	"fmt"
	"strings"
)

// ErrTooManyErrors is the Err of the final LineError when Parse stops after
// collecting MaxErrors line errors.
var ErrTooManyErrors = errors.New("too many errors, parsing stopped")

// LineError is an error attributed to one line of a JSONL file.
type LineError struct {
	Line int
	Err  error
}

func (e *LineError) Error() string {
	return fmt.Sprintf("line %d: %v", e.Line, e.Err)
}

// Unwrap returns the underlying error.
func (e *LineError) Unwrap() error { return e.Err }

// Errors is every line error from one Parse call, in line order. Parse
// returns it as its error value whenever it is non-empty.
type Errors []*LineError

func (es Errors) Error() string {
	switch len(es) {
	case 0:
		return "no errors"
	case 1:
		return es[0].Error()
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%d errors:", len(es))
	for _, e := range es {
		b.WriteString("\n")
		b.WriteString(e.Error())
	}
	return b.String()
}

// Unwrap exposes each line error to errors.Is and errors.As.
func (es Errors) Unwrap() []error {
	out := make([]error, len(es))
	for i, e := range es {
		out[i] = e
	}
	return out
}

// FieldError is a validation failure on one field of a fact. Field is the
// JSON path of the field, for example "source.method".
type FieldError struct {
	Field  string
	Reason string
}

func (e FieldError) Error() string {
	return e.Field + ": " + e.Reason
}

// FieldErrors is every validation failure on one fact, in schema order.
// Validate returns it as its error value whenever it is non-empty.
type FieldErrors []FieldError

func (es FieldErrors) Error() string {
	parts := make([]string, len(es))
	for i, e := range es {
		parts[i] = e.Error()
	}
	return strings.Join(parts, "; ")
}

// Unwrap exposes each field error to errors.Is and errors.As.
func (es FieldErrors) Unwrap() []error {
	out := make([]error, len(es))
	for i, e := range es {
		out[i] = e
	}
	return out
}
