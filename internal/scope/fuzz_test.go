package scope

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/attesting/attest/internal/fact"
)

// FuzzParse checks that no input can make Parse panic, that every scope
// Parse returns satisfies Validate and is self-consistent under Authorize
// and Check, and that marshaling it back to YAML and parsing again yields
// the same scope.
func FuzzParse(f *testing.F) {
	entries, err := os.ReadDir(fixture(""))
	if err != nil {
		f.Fatal(err)
	}
	for _, e := range entries {
		if filepath.Ext(e.Name()) != ".yaml" {
			continue
		}
		data, err := os.ReadFile(fixture(e.Name()))
		if err != nil {
			f.Fatal(err)
		}
		f.Add(data)
	}
	f.Add([]byte(""))
	f.Add([]byte("version: 1\n"))
	f.Add([]byte("&a [*a]\n"))
	f.Add([]byte("a: &a\n  b: *a\n"))
	f.Add([]byte("version: !!binary AAAA\n"))
	f.Add([]byte("grants:\n  - id: g1\n    subject: {type: host, identifier: x}\n    predicates: [os.version]\nversion: 1\n"))

	f.Fuzz(func(t *testing.T, data []byte) {
		s, err := Parse(bytes.NewReader(data))
		if err != nil {
			if s != nil {
				t.Fatal("scope returned alongside an error")
			}
			return
		}
		if s == nil {
			t.Fatal("nil scope without error")
		}
		if verr := s.Validate(); verr != nil {
			t.Fatalf("Parse returned an invalid scope: %v", verr)
		}
		for _, g := range s.Grants {
			for _, p := range g.Predicates {
				got, ref := s.Authorize(g.Subject, p)
				if ref != nil || got == nil || got.ID != g.ID {
					t.Fatalf("grant %s does not authorize its own pair: got=%v ref=%v", g.ID, got, ref)
				}
				fct := &fact.Fact{Subject: g.Subject, Predicate: p, ScopeRef: g.ID}
				if ref := s.Check(fct); ref != nil {
					t.Fatalf("Check refused a fact the scope covers: %v", ref)
				}
				fct.ScopeRef = g.ID + "-x"
				if ref := s.Check(fct); ref == nil || ref.Rule != RuleScopeRefMismatch {
					t.Fatalf("Check accepted a wrong scope_ref: %v", ref)
				}
			}
		}
		out, err := yaml.Marshal(s)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		again, err := Parse(bytes.NewReader(out))
		if err != nil {
			t.Fatalf("re-parse of marshaled scope failed: %v\n%s", err, out)
		}
		if !reflect.DeepEqual(s, again) {
			t.Fatalf("round trip changed the scope:\n%+v\n%+v", s, again)
		}
		if _, err := json.Marshal(s); err != nil {
			t.Fatalf("json: %v", err)
		}
	})
}
