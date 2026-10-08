package scope

import (
	"fmt"
	"slices"
	"strings"

	"github.com/attesting/attest/internal/fact"
)

// Rule names the scope rule a refusal failed.
type Rule string

const (
	// RuleSubjectNotGranted means no grant names the fact's subject.
	RuleSubjectNotGranted Rule = "subject-not-granted"
	// RulePredicateNotGranted means grants name the subject, but none of
	// them lists the predicate.
	RulePredicateNotGranted Rule = "predicate-not-granted"
	// RuleScopeRefMismatch means the pair is covered, but the fact's
	// scope_ref is not the id of the covering grant.
	RuleScopeRefMismatch Rule = "scope-ref-mismatch"
)

// Refusal records why a subject and predicate pair, or a fact, was refused.
// It is data for the refusal log, not an error: the collect command logs
// every refusal and continues.
type Refusal struct {
	// FactID is set when the refusal came from Check; empty from Authorize.
	FactID    string
	Subject   fact.Subject
	Predicate string
	Rule      Rule
	// Grants names the grants nearest to covering the pair: for
	// RulePredicateNotGranted, every grant naming the subject; for
	// RuleScopeRefMismatch, the covering grant. Empty for
	// RuleSubjectNotGranted.
	Grants []string
	// Consents is parallel to Grants: Consents[i] is the consent_ref of
	// Grants[i], or "" where that grant carries none. It is here so a
	// refusal log line can name the instrument the collection was refused
	// under, not just the grant id, which is what makes the log readable as
	// an audit trail by someone holding the signed paperwork rather than
	// the scope file.
	Consents []string
	// ScopeRef is the fact's claimed scope_ref, set for RuleScopeRefMismatch.
	ScopeRef string
}

// consentOf returns the single consent reference carried by the refusal's
// grants, and true, when exactly one grant is named and it carries one.
func (r *Refusal) consentOf() (string, bool) {
	if len(r.Grants) != 1 || len(r.Consents) != 1 || r.Consents[0] == "" {
		return "", false
	}
	return r.Consents[0], true
}

// String renders the refusal as one log line that names the subject, the
// predicate, the rule, and the grant that would have had to cover it.
func (r *Refusal) String() string {
	if r == nil {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "refused %s %s %s", r.Subject.Type, quote(r.Subject.Identifier), r.Predicate)
	if r.FactID != "" {
		fmt.Fprintf(&b, " (fact %s)", r.FactID)
	}
	fmt.Fprintf(&b, ": %s: ", r.Rule)
	switch r.Rule {
	case RuleSubjectNotGranted:
		b.WriteString("no grant names this subject")
	case RulePredicateNotGranted:
		fmt.Fprintf(&b, "grant %s names the subject but does not list this predicate", joinQuoted(r.Grants))
		if len(r.Grants) > 1 {
			return strings.Replace(b.String(), "grant ", "grants ", 1)
		}
	case RuleScopeRefMismatch:
		fmt.Fprintf(&b, "fact claims scope_ref %s but the covering grant is %s", quote(r.ScopeRef), joinQuoted(r.Grants))
	default:
		b.WriteString("unknown rule")
		return b.String()
	}
	if consent, ok := r.consentOf(); ok {
		fmt.Fprintf(&b, " (consent %s)", quote(consent))
	}
	return b.String()
}

func joinQuoted(ids []string) string {
	parts := make([]string, len(ids))
	for i, id := range ids {
		parts[i] = quote(id)
	}
	return strings.Join(parts, ", ")
}

// Authorize reports whether the scope covers predicate for subject. On
// success it returns a copy of the covering grant, whose ID the collector
// writes into the fact's scope_ref. Otherwise it returns a Refusal naming the
// rule that failed. A nil scope authorizes nothing.
func (s *Scope) Authorize(subject fact.Subject, predicate string) (*Grant, *Refusal) {
	var naming, consents []string
	if s != nil {
		for i := range s.Grants {
			g := &s.Grants[i]
			if g.Subject != subject {
				continue
			}
			naming = append(naming, g.ID)
			consent, _ := g.Consent()
			consents = append(consents, consent)
			if slices.Contains(g.Predicates, predicate) {
				cp := *g
				cp.Predicates = slices.Clone(g.Predicates)
				// Clone the consent reference too: the returned grant is
				// the caller's copy and must not alias the scope.
				if g.ConsentRef != nil {
					ref := *g.ConsentRef
					cp.ConsentRef = &ref
				}
				return &cp, nil
			}
		}
	}
	ref := &Refusal{Subject: subject, Predicate: predicate, Rule: RuleSubjectNotGranted}
	if len(naming) > 0 {
		ref.Rule = RulePredicateNotGranted
		ref.Grants = naming
		ref.Consents = consents
	}
	return nil, ref
}

// Check is the hard gate on an emitted fact: the fact's subject and
// predicate must be covered, and its scope_ref must be the id of the
// covering grant. A nil return means the fact may be written. A nil scope
// refuses every fact.
func (s *Scope) Check(f *fact.Fact) *Refusal {
	if f == nil {
		return &Refusal{Rule: RuleSubjectNotGranted}
	}
	g, ref := s.Authorize(f.Subject, f.Predicate)
	if ref != nil {
		ref.FactID = f.ID
		return ref
	}
	if f.ScopeRef != g.ID {
		consent, _ := g.Consent()
		return &Refusal{
			FactID:    f.ID,
			Subject:   f.Subject,
			Predicate: f.Predicate,
			Rule:      RuleScopeRefMismatch,
			Grants:    []string{g.ID},
			Consents:  []string{consent},
			ScopeRef:  f.ScopeRef,
		}
	}
	return nil
}
