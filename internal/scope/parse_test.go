package scope

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/attesting/attest/internal/fact"
)

func TestParseValid(t *testing.T) {
	s := parseFixture(t, "valid.yaml")
	if s.Version != 1 || len(s.Grants) != 3 {
		t.Fatalf("got version %d, %d grants", s.Version, len(s.Grants))
	}
	g := s.Grants[1]
	if g.ID != "g-laptop-02-crypto" || g.Subject != (fact.Subject{Type: "host", Identifier: "laptop-02"}) || len(g.Predicates) != 1 {
		t.Fatalf("grant 1 = %+v", g)
	}
	m := parseFixture(t, "valid-minimal.yaml")
	if m.Grants[0].Subject.Identifier != "Tony's MacBook Pro" {
		t.Fatalf("minimal: %+v", m.Grants[0])
	}
}

func TestParseInvalidFixtures(t *testing.T) {
	cases := []struct {
		file     string
		contains []string
	}{
		{"invalid-syntax.yaml", []string{"scope: parse:"}},
		{"invalid-unknown-field.yaml", []string{"scope: parse:", "consent_ref"}},
		{"invalid-unknown-top-level.yaml", []string{"scope: parse:", "engagement"}},
		{"invalid-version.yaml", []string{"version: must be 1, got 2"}},
		{"invalid-version-missing.yaml", []string{"version: must be 1, got 0"}},
		{"invalid-version-type.yaml", []string{"scope: parse:", "!!str"}},
		{"invalid-no-grants.yaml", []string{"grants: must name at least one grant"}},
		{"invalid-duplicate-id.yaml", []string{`grants[1].id: "g1" repeats the id of grants[0]`}},
		{"invalid-id-shape.yaml", []string{"grants[0].id: must be ASCII letters", "grants[1].id: must not be empty"}},
		{"invalid-overlap.yaml", []string{`grants[1].predicates[0]: "os.version" is already granted for this subject by grants[0] ("g-all")`}},
		{"invalid-unknown-predicate.yaml", []string{
			`grants[0].predicates[1]: "os.versoin" is not a registered predicate`,
			`grants[0].predicates[2]: "*" is not a registered predicate`,
		}},
		{"invalid-duplicate-predicate.yaml", []string{`grants[0].predicates[2]: "os.version" repeats predicates[0]`}},
		{"invalid-wildcard.yaml", []string{
			"grants[0].subject.identifier: must name one subject exactly; wildcards are not supported",
			"grants[1].subject.identifier: must name one subject exactly",
		}},
		{"invalid-subject.yaml", []string{
			"grants[0].subject.type: must be lowercase",
			"grants[0].subject.identifier: must not be empty",
			"grants[1].subject.type: must not be empty",
			"grants[1].subject.identifier: must not be empty",
		}},
		{"invalid-no-predicates.yaml", []string{
			"grants[0].predicates: must list at least one predicate",
			"grants[1].predicates: must list at least one predicate",
		}},
		{"invalid-predicates-not-list.yaml", []string{"scope: parse:"}},
		{"invalid-duplicate-key.yaml", []string{"scope: parse:", "already defined"}},
		{"invalid-multiple-documents.yaml", []string{"more than one YAML document"}},
		{"invalid-empty.yaml", []string{"holds no document"}},
		{"invalid-scalar-document.yaml", []string{"scope: parse:"}},
	}
	for _, tc := range cases {
		t.Run(tc.file, func(t *testing.T) {
			s, err := Parse(bytes.NewReader(readFixture(t, tc.file)))
			if err == nil {
				t.Fatalf("accepted: %+v", s)
			}
			if s != nil {
				t.Fatal("scope returned alongside an error")
			}
			for _, sub := range tc.contains {
				if !strings.Contains(err.Error(), sub) {
					t.Errorf("error %q\n  does not contain %q", err.Error(), sub)
				}
			}
		})
	}
}

func TestParseInput(t *testing.T) {
	cases := []struct {
		name     string
		input    string
		contains string
	}{
		{"empty", "", "file is empty"},
		{"whitespace", "  \n\t\n", "file is empty"},
		{"invalid utf8", "version: 1\xff\n", "not valid UTF-8"},
		{"over the size limit", "# " + strings.Repeat("x", MaxBytes) + "\n", "exceeds 1048576 bytes"},
		{"null document", "~\n", "version: must be 1, got 0"},
		{"list document", "- a\n- b\n", "scope: parse:"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse(strings.NewReader(tc.input))
			if err == nil || !strings.Contains(err.Error(), tc.contains) {
				t.Fatalf("got %v, want %q", err, tc.contains)
			}
		})
	}
}

func TestParseFileAtTheSizeLimit(t *testing.T) {
	body := "version: 1\ngrants:\n  - id: g1\n    subject: {type: host, identifier: laptop-01}\n    predicates: [disk_encryption.enabled]\n"
	pad := "# " + strings.Repeat("x", MaxBytes-len(body)-3) + "\n"
	input := pad + body
	if len(input) != MaxBytes {
		t.Fatalf("test input is %d bytes, want %d", len(input), MaxBytes)
	}
	if _, err := Parse(strings.NewReader(input)); err != nil {
		t.Fatalf("file of exactly MaxBytes rejected: %v", err)
	}
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("disk on fire") }

func TestParseReadError(t *testing.T) {
	_, err := Parse(failingReader{})
	if err == nil || !strings.Contains(err.Error(), "scope: read: disk on fire") {
		t.Fatalf("got %v", err)
	}
}

func TestParseErrorsAreFieldErrors(t *testing.T) {
	_, err := Parse(bytes.NewReader(readFixture(t, "invalid-subject.yaml")))
	var errs FieldErrors
	if !errors.As(err, &errs) {
		t.Fatalf("got %T", err)
	}
	if len(errs) != 4 {
		t.Fatalf("got %d errors: %v", len(errs), errs)
	}
	var fe FieldError
	if !errors.As(err, &fe) || fe.Path != "grants[0].subject.type" {
		t.Fatalf("errors.As FieldError: %+v", fe)
	}
}
