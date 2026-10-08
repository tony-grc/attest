package scope

import "github.com/attesting/attest/internal/fact"

// SchemaVersion is the only scope.yaml schema version this build accepts.
const SchemaVersion = 1

// MaxBytes is the largest scope.yaml Parse accepts.
const MaxBytes = 1 << 20

// MaxConsentRefBytes caps a grant's consent_ref. It is generous because the
// reference is written for a human auditor to follow back to the instrument,
// not parsed: "Annex B to the MSA dated 2026-01-15" is a legitimate value.
const MaxConsentRefBytes = 256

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
	// ConsentRef optionally names the instrument that authorized this
	// grant: an annex, a per-person authorization id, or any reference an
	// auditor can follow back to a signed document. It is opaque to attest,
	// which never resolves or fetches it; it exists so a collected fact and
	// a refusal can both be traced to the consent that permitted or failed
	// to permit them.
	//
	// It is a pointer so that an absent key and a present but empty value
	// are different things: omitting consent_ref is allowed, writing
	// consent_ref: "" is an error, because a generator that loses the
	// reference should fail loudly rather than record that there was none.
	ConsentRef *string `yaml:"consent_ref,omitempty"`
}

// Consent returns the grant's consent reference and whether it carries one.
func (g *Grant) Consent() (string, bool) {
	if g == nil || g.ConsentRef == nil {
		return "", false
	}
	return *g.ConsentRef, true
}
