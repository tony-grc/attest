package fact

import (
	"slices"
	"strings"
)

// ValueType is the JSON type a registered predicate's value must have.
type ValueType string

const (
	// TypeBoolean values are JSON true or false.
	TypeBoolean ValueType = "boolean"
	// TypeInteger values are JSON numbers that fit in a signed 64-bit integer,
	// written without a fraction or exponent.
	TypeInteger ValueType = "integer"
	// TypeString values are JSON strings.
	TypeString ValueType = "string"
	// TypeObject values are small JSON objects within the value limits. No
	// v0.1 predicate uses it.
	TypeObject ValueType = "object"
)

// Predicate is one registry entry.
type Predicate struct {
	Name string
	Type ValueType
}

// registry is the v0.1 predicate registry, mirrored from the "Registry v0.1"
// table in docs/predicates.md. A test asserts that the two agree, so a
// predicate is added here only alongside its documentation and, per the
// governance rule there, a crosswalk rule that consumes it.
//
//nolint:gochecknoglobals // immutable lookup table, built once and never written
var registry = indexPredicates([]Predicate{
	{Name: "admin_users.count", Type: TypeInteger},
	{Name: "disk_encryption.enabled", Type: TypeBoolean},
	{Name: "firewall.enabled", Type: TypeBoolean},
	{Name: "mfa.enforced", Type: TypeBoolean},
	{Name: "os.patch_age_days", Type: TypeInteger},
	{Name: "os.version", Type: TypeString},
	{Name: "password_policy.min_length", Type: TypeInteger},
	{Name: "screen_lock.max_timeout_seconds", Type: TypeInteger},
})

func indexPredicates(entries []Predicate) map[string]Predicate {
	m := make(map[string]Predicate, len(entries))
	for _, p := range entries {
		m[p.Name] = p
	}
	return m
}

// LookupPredicate returns the registry entry for name.
func LookupPredicate(name string) (Predicate, bool) {
	p, ok := registry[name]
	return p, ok
}

// Predicates returns a copy of the registry sorted by name.
func Predicates() []Predicate {
	out := make([]Predicate, 0, len(registry))
	for _, p := range registry {
		out = append(out, p)
	}
	slices.SortFunc(out, func(a, b Predicate) int {
		return strings.Compare(a.Name, b.Name)
	})
	return out
}
