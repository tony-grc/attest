package scope

import (
	"errors"
	"strings"
	"testing"

	"github.com/attesting/attest/internal/fact"
)

func validScope() *Scope {
	return &Scope{
		Version: SchemaVersion,
		Grants: []Grant{
			{
				ID:         "g-laptop-01",
				Subject:    fact.Subject{Type: "host", Identifier: "laptop-01"},
				Predicates: []string{"disk_encryption.enabled", "os.version"},
			},
			{
				ID:         "g-laptop-02",
				Subject:    fact.Subject{Type: "host", Identifier: "laptop-02"},
				Predicates: []string{"os.version"},
			},
		},
	}
}

func TestValidateValid(t *testing.T) {
	if err := validScope().Validate(); err != nil {
		t.Fatal(err)
	}
	if err := Validate(validScope()); err != nil {
		t.Fatal(err)
	}
}

func TestValidateNil(t *testing.T) {
	err := Validate(nil)
	if err == nil || !strings.Contains(err.Error(), "scope: is nil") {
		t.Fatalf("got %v", err)
	}
}

func TestValidateRules(t *testing.T) {
	cases := []struct {
		name     string
		mutate   func(s *Scope)
		path     string
		contains string
	}{
		{"version zero", func(s *Scope) { s.Version = 0 }, "version", "must be 1, got 0"},
		{"version two", func(s *Scope) { s.Version = 2 }, "version", "must be 1, got 2"},
		{"no grants", func(s *Scope) { s.Grants = nil }, "grants", "at least one grant"},
		{"id empty", func(s *Scope) { s.Grants[0].ID = "" }, "grants[0].id", "must not be empty"},
		{"id with slash", func(s *Scope) { s.Grants[1].ID = "g/2" }, "grants[1].id", "ASCII letters"},
		{"id too long", func(s *Scope) { s.Grants[1].ID = strings.Repeat("g", fact.MaxNameBytes+1) }, "grants[1].id", "exceeds 64 bytes"},
		{"id repeated", func(s *Scope) { s.Grants[1].ID = "g-laptop-01" }, "grants[1].id", `"g-laptop-01" repeats the id of grants[0]`},
		{"subject type empty", func(s *Scope) { s.Grants[0].Subject.Type = "" }, "grants[0].subject.type", "must not be empty"},
		{"subject type uppercase", func(s *Scope) { s.Grants[0].Subject.Type = "Host" }, "grants[0].subject.type", "lowercase"},
		{"identifier empty", func(s *Scope) { s.Grants[0].Subject.Identifier = "" }, "grants[0].subject.identifier", "must not be empty"},
		{"identifier control char", func(s *Scope) { s.Grants[0].Subject.Identifier = "a\tb" }, "grants[0].subject.identifier", "control characters"},
		{"identifier star", func(s *Scope) { s.Grants[0].Subject.Identifier = "*" }, "grants[0].subject.identifier", "wildcards are not supported"},
		{"identifier glob", func(s *Scope) { s.Grants[0].Subject.Identifier = "laptop-?" }, "grants[0].subject.identifier", "wildcards are not supported"},
		{"no predicates", func(s *Scope) { s.Grants[1].Predicates = nil }, "grants[1].predicates", "at least one predicate"},
		{"empty predicates", func(s *Scope) { s.Grants[1].Predicates = []string{} }, "grants[1].predicates", "at least one predicate"},
		{"unknown predicate", func(s *Scope) { s.Grants[0].Predicates[1] = "os.versoin" }, "grants[0].predicates[1]", `"os.versoin" is not a registered predicate`},
		{"empty predicate", func(s *Scope) { s.Grants[0].Predicates[1] = "" }, "grants[0].predicates[1]", `"" is not a registered predicate`},
		{"long predicate is truncated", func(s *Scope) { s.Grants[0].Predicates[1] = strings.Repeat("p", 100) }, "grants[0].predicates[1]", strings.Repeat("p", 64) + `..."`},
		{"predicate repeated in grant", func(s *Scope) { s.Grants[0].Predicates[1] = "disk_encryption.enabled" }, "grants[0].predicates[1]", `"disk_encryption.enabled" repeats predicates[0]`},
		{"pair granted twice", func(s *Scope) { s.Grants[1].Subject.Identifier = "laptop-01" }, "grants[1].predicates[0]", `"os.version" is already granted for this subject by grants[0] ("g-laptop-01")`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := validScope()
			tc.mutate(s)
			err := s.Validate()
			var errs FieldErrors
			if !errors.As(err, &errs) {
				t.Fatalf("got %T %v, want FieldErrors", err, err)
			}
			if len(errs) != 1 {
				t.Fatalf("got %d errors, want 1: %v", len(errs), errs)
			}
			if errs[0].Path != tc.path {
				t.Errorf("path %q, want %q", errs[0].Path, tc.path)
			}
			if !strings.Contains(errs[0].Reason, tc.contains) {
				t.Errorf("reason %q does not contain %q", errs[0].Reason, tc.contains)
			}
		})
	}
}

func TestValidateAccepts(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(s *Scope)
	}{
		{"same subject, disjoint predicates, two grants", func(s *Scope) {
			s.Grants[1].Subject.Identifier = "laptop-01"
			s.Grants[1].Predicates = []string{"firewall.enabled"}
		}},
		{"different subject types with the same identifier", func(s *Scope) {
			s.Grants[1].Subject = fact.Subject{Type: "user", Identifier: "laptop-01"}
		}},
		{"identifier with spaces and punctuation", func(s *Scope) {
			s.Grants[0].Subject.Identifier = "Tony's MacBook Pro (16-inch, 2024)"
		}},
		{"id at the limit", func(s *Scope) {
			s.Grants[0].ID = strings.Repeat("g", fact.MaxNameBytes)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := validScope()
			tc.mutate(s)
			if err := s.Validate(); err != nil {
				t.Fatalf("rejected: %v", err)
			}
		})
	}
}

func TestValidateReportsEverythingInDocumentOrder(t *testing.T) {
	s := validScope()
	s.Version = 3
	s.Grants[0].ID = ""
	s.Grants[1].Predicates = []string{"nope"}
	err := s.Validate()
	var errs FieldErrors
	if !errors.As(err, &errs) {
		t.Fatalf("got %T", err)
	}
	paths := make([]string, len(errs))
	for i, e := range errs {
		paths[i] = e.Path
	}
	want := "version grants[0].id grants[1].predicates[0]"
	if got := strings.Join(paths, " "); got != want {
		t.Fatalf("paths %q, want %q", got, want)
	}
	if !strings.HasPrefix(err.Error(), "scope: version: must be 1, got 3; ") {
		t.Fatalf("message %q", err.Error())
	}
}

func TestValidateAfterUnknownPredicateSkipsOverlapCheck(t *testing.T) {
	// An unregistered predicate is reported once, not also as an overlap.
	s := validScope()
	s.Grants[0].Predicates = []string{"nope"}
	s.Grants[1].Subject.Identifier = "laptop-01"
	s.Grants[1].Predicates = []string{"nope"}
	err := s.Validate()
	var errs FieldErrors
	if !errors.As(err, &errs) || len(errs) != 2 {
		t.Fatalf("got %v", err)
	}
	for _, e := range errs {
		if !strings.Contains(e.Reason, "not a registered predicate") {
			t.Fatalf("unexpected reason: %v", e)
		}
	}
}
