package scope

import "github.com/attesting/attest/internal/fact"

// SchemaVersion is the only scope.yaml schema version this build accepts.
const SchemaVersion = 1

// MaxBytes is the largest scope.yaml Parse accepts.
const MaxBytes = 1 << 20

// Scope is a parsed scope.yaml.
type Scope struct {
	// Version is the schema version; must equal SchemaVersion.
	Version int `yaml:"version"`
	// Grants is the list of authorizations, in file order.
	Grants []Grant `yaml:"grants"`
}

// Grant authorizes collection of the listed predicates for one subject.
type Grant struct {
	// ID is what fact.scope_ref refers to. Unique within the scope; shape
	// per fact.ValidateRef.
	ID string `yaml:"id"`
	// Subject is matched by exact string equality on type and identifier.
	Subject fact.Subject `yaml:"subject"`
	// Predicates are registry predicate names authorized for Subject.
	Predicates []string `yaml:"predicates"`
}
