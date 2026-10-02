package fact

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"testing"
)

func TestRegistryLookup(t *testing.T) {
	cases := []struct {
		name string
		ok   bool
		typ  ValueType
	}{
		{"disk_encryption.enabled", true, TypeBoolean},
		{"os.version", true, TypeString},
		{"os.patch_age_days", true, TypeInteger},
		{"firewall.enabled", true, TypeBoolean},
		{"screen_lock.max_timeout_seconds", true, TypeInteger},
		{"mfa.enforced", true, TypeBoolean},
		{"password_policy.min_length", true, TypeInteger},
		{"admin_users.count", true, TypeInteger},
		{"", false, ""},
		{"os.Version", false, ""},
		{"edr.installed", false, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, ok := LookupPredicate(tc.name)
			if ok != tc.ok {
				t.Fatalf("ok=%v, want %v", ok, tc.ok)
			}
			if ok && (p.Name != tc.name || p.Type != tc.typ) {
				t.Fatalf("got %+v", p)
			}
		})
	}
}

func TestPredicatesSortedAndCopied(t *testing.T) {
	ps := Predicates()
	if len(ps) != 8 {
		t.Fatalf("got %d predicates, want 8", len(ps))
	}
	if !slices.IsSortedFunc(ps, func(a, b Predicate) int {
		return compareStrings(a.Name, b.Name)
	}) {
		t.Fatalf("not sorted: %v", ps)
	}
	ps[0].Name = "mutated"
	if _, ok := LookupPredicate("mutated"); ok {
		t.Fatal("Predicates returned the registry's own storage")
	}
}

func compareStrings(a, b string) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	default:
		return 0
	}
}

// TestRegistryMatchesDocs parses the "Registry v0.1" table in
// docs/predicates.md and asserts the Go table carries the same names and
// types. The registry is the Go table; the markdown is read here only so the
// two cannot drift apart.
func TestRegistryMatchesDocs(t *testing.T) {
	doc, err := os.ReadFile(filepath.Join("..", "..", "docs", "predicates.md"))
	if err != nil {
		t.Fatalf("read docs: %v", err)
	}
	row := regexp.MustCompile("(?m)^\\| `([a-z_]+\\.[a-z_]+)` \\| (boolean|integer|string|object) \\|")
	var fromDocs []Predicate
	for _, m := range row.FindAllStringSubmatch(string(doc), -1) {
		fromDocs = append(fromDocs, Predicate{Name: m[1], Type: ValueType(m[2])})
	}
	if len(fromDocs) == 0 {
		t.Fatal("no registry rows found in docs/predicates.md; the table format changed")
	}
	slices.SortFunc(fromDocs, func(a, b Predicate) int { return compareStrings(a.Name, b.Name) })
	got := Predicates()
	if !slices.Equal(got, fromDocs) {
		t.Fatalf("registry drift\n  go:   %v\n  docs: %v", got, fromDocs)
	}
}
