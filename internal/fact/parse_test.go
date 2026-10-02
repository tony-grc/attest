package fact

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
)

type wantLine struct {
	line     int
	contains []string
}

func checkErrors(t *testing.T, err error, want []wantLine) {
	t.Helper()
	if len(want) == 0 {
		if err != nil {
			t.Fatalf("unexpected errors:\n%v", err)
		}
		return
	}
	var errs Errors
	if !errors.As(err, &errs) {
		t.Fatalf("error is %T, want Errors: %v", err, err)
	}
	if len(errs) != len(want) {
		t.Fatalf("got %d errors, want %d:\n%v", len(errs), len(want), errs)
	}
	for i, w := range want {
		got := errs[i]
		if got.Line != w.line {
			t.Errorf("error %d: line %d, want %d (%v)", i, got.Line, w.line, got)
		}
		for _, sub := range w.contains {
			if !strings.Contains(got.Error(), sub) {
				t.Errorf("error %d: %q does not contain %q", i, got.Error(), sub)
			}
		}
	}
}

func TestParseFixtures(t *testing.T) {
	cases := []struct {
		name  string
		file  string
		facts int
		errs  []wantLine
	}{
		{name: "valid", file: "valid.jsonl", facts: 8},
		{name: "redaction fixture is valid input", file: "redaction.jsonl", facts: 3},
		{name: "invalid json", file: "invalid-json.jsonl", errs: []wantLine{
			{1, []string{"invalid JSON"}},
		}},
		{name: "not an object", file: "invalid-not-object.jsonl", errs: []wantLine{
			{1, []string{"fact: expected object, got JSON array"}},
			{2, []string{"fact: expected object, got JSON number"}},
			{3, []string{"fact: expected object, got JSON string"}},
		}},
		{name: "unknown field", file: "invalid-unknown-field.jsonl", errs: []wantLine{
			{1, []string{`unknown field "note"`}},
		}},
		{name: "duplicate key", file: "invalid-duplicate-key.jsonl", errs: []wantLine{
			{1, []string{`duplicate key "value"`}},
			{2, []string{`duplicate key "name" in collector`}},
		}},
		{name: "id", file: "invalid-id.jsonl", errs: []wantLine{
			{1, []string{`id: must start with "f-"`}},
			{2, []string{"id: ", "lowercase canonical UUID"}},
			{3, []string{"id: ", "version 7"}},
			{4, []string{"id: ", "variant"}},
			{5, []string{"id: ", "8-4-4-4-12"}},
		}},
		{name: "class", file: "invalid-class.jsonl", errs: []wantLine{
			{1, []string{`class: "document" is not an accepted class`, `accepts only "observation"`}},
			{2, []string{`class: "assertion" is not an accepted class`}},
			{3, []string{`class: "" is not an accepted class`}},
			{4, []string{`class: "Observation" is not an accepted class`}},
		}},
		{name: "observed_at", file: "invalid-observed-at.jsonl", errs: []wantLine{
			{1, []string{"observed_at: ", "YYYY-MM-DDTHH:MM:SSZ"}},
			{2, []string{"observed_at: ", "YYYY-MM-DDTHH:MM:SSZ"}},
			{3, []string{"observed_at: ", "YYYY-MM-DDTHH:MM:SSZ"}},
			{4, []string{"observed_at: ", "YYYY-MM-DDTHH:MM:SSZ"}},
			{5, []string{"observed_at: ", "YYYY-MM-DDTHH:MM:SSZ"}},
		}},
		{name: "predicate", file: "invalid-predicate.jsonl", errs: []wantLine{
			{1, []string{`predicate: "disk_encryption.enabld" is not in the registry`}},
			{2, []string{`predicate: "edr.installed" is not in the registry`}},
		}},
		{name: "value type", file: "invalid-value-type.jsonl", errs: []wantLine{
			{1, []string{"value: predicate disk_encryption.enabled expects a boolean, got string"}},
			{2, []string{"value: predicate os.patch_age_days expects an integer, got string"}},
			{3, []string{"value: predicate os.patch_age_days expects an integer, got a number that is not a 64-bit integer"}},
			{4, []string{"value: predicate os.version expects a string, got number"}},
		}},
		{name: "value shape", file: "invalid-value-shape.jsonl", errs: []wantLine{
			{1, []string{"value: null is not allowed"}},
			{2, []string{"value: arrays are not allowed"}},
			{3, []string{"value: missing"}},
		}},
		{name: "method", file: "invalid-method.jsonl", errs: []wantLine{
			{1, []string{`source.method: "document" is not an accepted method`, `"command", "api"`}},
			{2, []string{`source.method: "shell" is not an accepted method`}},
		}},
		{name: "missing fields", file: "invalid-missing-fields.jsonl", errs: []wantLine{
			{1, []string{"collector.name: must not be empty", "collector.version: must not be empty"}},
			{2, []string{"scope_ref: must not be empty"}},
			{3, []string{
				"subject.type: must be lowercase",
				"subject.identifier: has leading or trailing whitespace",
				"source.detail: must not be empty",
				"scope_ref: must be ASCII letters",
			}},
		}},
		{name: "duplicate id", file: "invalid-duplicate-id.jsonl", facts: 1, errs: []wantLine{
			{2, []string{"id: duplicate of line 1"}},
		}},
		{name: "trailing data", file: "invalid-trailing-data.jsonl", errs: []wantLine{
			{1, []string{"trailing data after the fact object"}},
		}},
		{name: "invalid utf8", file: "invalid-utf8.jsonl", errs: []wantLine{
			{1, []string{"invalid UTF-8"}},
		}},
		{name: "mixed: parsing continues and reports every bad line", file: "mixed.jsonl", facts: 3, errs: []wantLine{
			{2, []string{`predicate: "os.versoin" is not in the registry`}},
			{5, []string{"invalid JSON"}},
			{6, []string{"id: duplicate of line 1"}},
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			facts, err := Parse(bytes.NewReader(readFixture(t, tc.file)))
			if len(facts) != tc.facts {
				t.Errorf("got %d facts, want %d", len(facts), tc.facts)
			}
			for i := range facts {
				if verr := Validate(&facts[i]); verr != nil {
					t.Errorf("Parse returned an invalid fact at index %d: %v", i, verr)
				}
			}
			checkErrors(t, err, tc.errs)
		})
	}
}

func TestParseLineHandling(t *testing.T) {
	valid := strings.TrimSuffix(validLine, "\n")
	cases := []struct {
		name  string
		input string
		facts int
		errs  []wantLine
	}{
		{name: "empty input", input: ""},
		{name: "only whitespace", input: "\n\n   \n\t\n"},
		{name: "no trailing newline", input: valid, facts: 1},
		{name: "crlf", input: valid + "\r\n", facts: 1},
		{name: "blank lines between facts are skipped and counted", input: "\n" + valid + "\n\n", facts: 1},
		{name: "line exactly at the limit", input: valid + strings.Repeat(" ", MaxLineBytes-len(valid)) + "\n", facts: 1},
		{name: "line one byte over the limit, parsing continues", input: strings.Repeat("x", MaxLineBytes+1) + "\n" + valid + "\n", facts: 1, errs: []wantLine{
			{1, []string{"line exceeds 65536 bytes"}},
		}},
		{name: "long line without newline", input: strings.Repeat("x", MaxLineBytes*3), errs: []wantLine{
			{1, []string{"line exceeds 65536 bytes"}},
		}},
		{name: "line numbers count blank lines", input: "\n\n{", errs: []wantLine{
			{3, []string{"invalid JSON"}},
		}},
		{name: "bom is rejected", input: "\ufeff" + valid, errs: []wantLine{
			{1, []string{"invalid JSON"}},
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			facts, err := Parse(strings.NewReader(tc.input))
			if len(facts) != tc.facts {
				t.Errorf("got %d facts, want %d", len(facts), tc.facts)
			}
			checkErrors(t, err, tc.errs)
		})
	}
}

func TestParseStopsAtMaxErrors(t *testing.T) {
	input := strings.Repeat("x\n", MaxErrors+50)
	facts, err := Parse(strings.NewReader(input))
	if len(facts) != 0 {
		t.Fatalf("got %d facts, want 0", len(facts))
	}
	var errs Errors
	if !errors.As(err, &errs) {
		t.Fatalf("error is %T, want Errors", err)
	}
	if len(errs) != MaxErrors+1 {
		t.Fatalf("got %d errors, want %d", len(errs), MaxErrors+1)
	}
	last := errs[len(errs)-1]
	if !errors.Is(last, ErrTooManyErrors) || last.Line != MaxErrors {
		t.Fatalf("last error = %v, want ErrTooManyErrors at line %d", last, MaxErrors)
	}
	if !errors.Is(err, ErrTooManyErrors) {
		t.Fatal("errors.Is through Errors failed")
	}
}

type failingReader struct {
	data []byte
	err  error
}

func (r *failingReader) Read(p []byte) (int, error) {
	if len(r.data) == 0 {
		return 0, r.err
	}
	n := copy(p, r.data)
	r.data = r.data[n:]
	return n, nil
}

func TestParseReadError(t *testing.T) {
	boom := errors.New("disk on fire")
	r := &failingReader{data: []byte(validLine), err: boom}
	facts, err := Parse(r)
	if len(facts) != 1 {
		t.Fatalf("got %d facts, want 1 before the read error", len(facts))
	}
	if !errors.Is(err, boom) {
		t.Fatalf("err = %v, want wrapped %v", err, boom)
	}
	checkErrors(t, err, []wantLine{{2, []string{"read: disk on fire"}}})
}

func TestErrorsFormatting(t *testing.T) {
	one := Errors{{Line: 3, Err: errors.New("bad")}}
	if got := one.Error(); got != "line 3: bad" {
		t.Errorf("single: %q", got)
	}
	two := Errors{{Line: 3, Err: errors.New("bad")}, {Line: 9, Err: errors.New("worse")}}
	if got := two.Error(); got != "2 errors:\nline 3: bad\nline 9: worse" {
		t.Errorf("multiple: %q", got)
	}
	if got := (Errors{}).Error(); got != "no errors" {
		t.Errorf("empty: %q", got)
	}
	var le *LineError
	if !errors.As(two, &le) || le.Line != 3 {
		t.Errorf("errors.As did not surface the first LineError")
	}
}

func TestParseDoesNotConsumeBeyondInput(t *testing.T) {
	// A reader that returns an error after EOF would reveal an extra Read.
	r := io.MultiReader(strings.NewReader(validLine), &failingReader{err: io.EOF})
	facts, err := Parse(r)
	if err != nil || len(facts) != 1 {
		t.Fatalf("facts=%d err=%v", len(facts), err)
	}
}
