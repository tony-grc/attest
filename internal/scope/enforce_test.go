package scope

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/attesting/attest/internal/fact"
)

func host(id string) fact.Subject {
	return fact.Subject{Type: "host", Identifier: id}
}

func TestAuthorize(t *testing.T) {
	s := parseFixture(t, "valid.yaml")
	cases := []struct {
		name      string
		subject   fact.Subject
		predicate string
		grant     string
		rule      Rule
		grants    []string
	}{
		{"covered by the single grant", host("laptop-01"), "os.version", "g-laptop-01", "", nil},
		{"covered by the first of two grants", host("laptop-02"), "disk_encryption.enabled", "g-laptop-02-crypto", "", nil},
		{"covered by the second of two grants", host("laptop-02"), "os.version", "g-laptop-02-os", "", nil},
		{"subject named, predicate not listed", host("laptop-02"), "firewall.enabled", "", RulePredicateNotGranted, []string{"g-laptop-02-crypto", "g-laptop-02-os"}},
		{"subject named, empty predicate", host("laptop-01"), "", "", RulePredicateNotGranted, []string{"g-laptop-01"}},
		{"subject not named", host("laptop-03"), "os.version", "", RuleSubjectNotGranted, nil},
		{"identifier is case-sensitive", host("Laptop-01"), "os.version", "", RuleSubjectNotGranted, nil},
		{"identifier is exact, not a prefix", host("laptop-0"), "os.version", "", RuleSubjectNotGranted, nil},
		{"subject type matters", fact.Subject{Type: "user", Identifier: "laptop-01"}, "os.version", "", RuleSubjectNotGranted, nil},
		{"empty subject", fact.Subject{}, "os.version", "", RuleSubjectNotGranted, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			g, ref := s.Authorize(tc.subject, tc.predicate)
			if tc.grant != "" {
				if ref != nil {
					t.Fatalf("refused: %v", ref)
				}
				if g == nil || g.ID != tc.grant {
					t.Fatalf("grant = %+v, want %s", g, tc.grant)
				}
				return
			}
			if g != nil {
				t.Fatalf("authorized by %s", g.ID)
			}
			if ref == nil {
				t.Fatal("no refusal")
			}
			if ref.Rule != tc.rule {
				t.Errorf("rule %s, want %s", ref.Rule, tc.rule)
			}
			if !reflect.DeepEqual(ref.Grants, tc.grants) {
				t.Errorf("grants %v, want %v", ref.Grants, tc.grants)
			}
			if ref.Subject != tc.subject || ref.Predicate != tc.predicate || ref.FactID != "" {
				t.Errorf("refusal = %+v", ref)
			}
		})
	}
}

func TestAuthorizeReturnsACopy(t *testing.T) {
	s := parseFixture(t, "valid.yaml")
	g, ref := s.Authorize(host("laptop-01"), "os.version")
	if ref != nil {
		t.Fatal(ref)
	}
	g.ID = "tampered"
	g.Predicates[0] = "tampered"
	if s.Grants[0].ID != "g-laptop-01" || s.Grants[0].Predicates[0] != "disk_encryption.enabled" {
		t.Fatal("Authorize exposed the scope's own storage")
	}
}

func TestAuthorizeNilScope(t *testing.T) {
	var s *Scope
	g, ref := s.Authorize(host("laptop-01"), "os.version")
	if g != nil || ref == nil || ref.Rule != RuleSubjectNotGranted {
		t.Fatalf("nil scope authorized something: g=%v ref=%v", g, ref)
	}
}

func testFact(subject fact.Subject, predicate, scopeRef string) *fact.Fact {
	return &fact.Fact{
		ID:         "f-0199b7a4-5c1e-7d3a-9f2b-4e8c1a7d2b61",
		Class:      fact.ClassObservation,
		ObservedAt: "2026-10-02T21:15:04Z",
		Collector:  fact.Collector{Name: "localhost", Version: "0.1.0"},
		Subject:    subject,
		Predicate:  predicate,
		Value:      json.RawMessage(`"14.6.1"`),
		Source:     fact.Source{Method: fact.MethodCommand, Detail: "sw_vers -productVersion"},
		ScopeRef:   scopeRef,
	}
}

func TestCheck(t *testing.T) {
	s := parseFixture(t, "valid.yaml")
	cases := []struct {
		name     string
		f        *fact.Fact
		rule     Rule
		grants   []string
		scopeRef string
	}{
		{"allowed", testFact(host("laptop-01"), "os.version", "g-laptop-01"), "", nil, ""},
		{"allowed under the second grant for a subject", testFact(host("laptop-02"), "os.version", "g-laptop-02-os"), "", nil, ""},
		{"scope_ref names another grant", testFact(host("laptop-02"), "os.version", "g-laptop-02-crypto"), RuleScopeRefMismatch, []string{"g-laptop-02-os"}, "g-laptop-02-crypto"},
		{"scope_ref names a grant that does not exist", testFact(host("laptop-01"), "os.version", "g-nope"), RuleScopeRefMismatch, []string{"g-laptop-01"}, "g-nope"},
		{"scope_ref empty", testFact(host("laptop-01"), "os.version", ""), RuleScopeRefMismatch, []string{"g-laptop-01"}, ""},
		{"predicate not granted", testFact(host("laptop-02"), "mfa.enforced", "g-laptop-02-os"), RulePredicateNotGranted, []string{"g-laptop-02-crypto", "g-laptop-02-os"}, ""},
		{"subject not granted", testFact(host("laptop-09"), "os.version", "g-laptop-01"), RuleSubjectNotGranted, nil, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ref := s.Check(tc.f)
			if tc.rule == "" {
				if ref != nil {
					t.Fatalf("refused: %v", ref)
				}
				return
			}
			if ref == nil {
				t.Fatal("allowed")
			}
			if ref.Rule != tc.rule {
				t.Errorf("rule %s, want %s", ref.Rule, tc.rule)
			}
			if !reflect.DeepEqual(ref.Grants, tc.grants) {
				t.Errorf("grants %v, want %v", ref.Grants, tc.grants)
			}
			if ref.ScopeRef != tc.scopeRef {
				t.Errorf("scope_ref %q, want %q", ref.ScopeRef, tc.scopeRef)
			}
			if ref.FactID != tc.f.ID || ref.Subject != tc.f.Subject || ref.Predicate != tc.f.Predicate {
				t.Errorf("refusal does not identify the fact: %+v", ref)
			}
		})
	}
}

func TestCheckNilInputs(t *testing.T) {
	s := parseFixture(t, "valid.yaml")
	if ref := s.Check(nil); ref == nil || ref.Rule != RuleSubjectNotGranted {
		t.Fatalf("nil fact: %v", ref)
	}
	var none *Scope
	if ref := none.Check(testFact(host("laptop-01"), "os.version", "g-laptop-01")); ref == nil || ref.Rule != RuleSubjectNotGranted {
		t.Fatalf("nil scope: %v", ref)
	}
}

func TestRefusalString(t *testing.T) {
	cases := []struct {
		name string
		ref  *Refusal
		want string
	}{
		{"nil", nil, ""},
		{"subject not granted", &Refusal{
			Subject: host("laptop-03"), Predicate: "os.version", Rule: RuleSubjectNotGranted,
		}, `refused host "laptop-03" os.version: subject-not-granted: no grant names this subject`},
		{"subject not granted, with fact", &Refusal{
			FactID: "f-1", Subject: host("laptop-03"), Predicate: "os.version", Rule: RuleSubjectNotGranted,
		}, `refused host "laptop-03" os.version (fact f-1): subject-not-granted: no grant names this subject`},
		{"predicate not granted, one grant", &Refusal{
			Subject: host("laptop-01"), Predicate: "mfa.enforced", Rule: RulePredicateNotGranted, Grants: []string{"g-laptop-01"},
		}, `refused host "laptop-01" mfa.enforced: predicate-not-granted: grant "g-laptop-01" names the subject but does not list this predicate`},
		{"predicate not granted, two grants", &Refusal{
			Subject: host("laptop-02"), Predicate: "mfa.enforced", Rule: RulePredicateNotGranted, Grants: []string{"g-a", "g-b"},
		}, `refused host "laptop-02" mfa.enforced: predicate-not-granted: grants "g-a", "g-b" names the subject but does not list this predicate`},
		{"scope_ref mismatch", &Refusal{
			FactID: "f-1", Subject: host("laptop-01"), Predicate: "os.version", Rule: RuleScopeRefMismatch, Grants: []string{"g-laptop-01"}, ScopeRef: "g-other",
		}, `refused host "laptop-01" os.version (fact f-1): scope-ref-mismatch: fact claims scope_ref "g-other" but the covering grant is "g-laptop-01"`},
		{"identifier with quotes and control characters is escaped", &Refusal{
			Subject: fact.Subject{Type: "host", Identifier: "a\"b\n"}, Predicate: "os.version", Rule: RuleSubjectNotGranted,
		}, `refused host "a\"b\n" os.version: subject-not-granted: no grant names this subject`},
		{"predicate not granted names the consent", &Refusal{
			Subject: host("laptop-01"), Predicate: "mfa.enforced", Rule: RulePredicateNotGranted,
			Grants: []string{"g-laptop-01"}, Consents: []string{"annex-b"},
		}, `refused host "laptop-01" mfa.enforced: predicate-not-granted: grant "g-laptop-01" names the subject but does not list this predicate (consent "annex-b")`},
		{"a grant with no consent adds nothing", &Refusal{
			Subject: host("laptop-01"), Predicate: "mfa.enforced", Rule: RulePredicateNotGranted,
			Grants: []string{"g-laptop-01"}, Consents: []string{""},
		}, `refused host "laptop-01" mfa.enforced: predicate-not-granted: grant "g-laptop-01" names the subject but does not list this predicate`},
		{"two grants name no single consent", &Refusal{
			Subject: host("laptop-02"), Predicate: "mfa.enforced", Rule: RulePredicateNotGranted,
			Grants: []string{"g-a", "g-b"}, Consents: []string{"annex-b", "annex-b"},
		}, `refused host "laptop-02" mfa.enforced: predicate-not-granted: grants "g-a", "g-b" names the subject but does not list this predicate`},
		{"scope_ref mismatch names the consent", &Refusal{
			FactID: "f-1", Subject: host("laptop-01"), Predicate: "os.version", Rule: RuleScopeRefMismatch,
			Grants: []string{"g-laptop-01"}, Consents: []string{"annex-b"}, ScopeRef: "g-other",
		}, `refused host "laptop-01" os.version (fact f-1): scope-ref-mismatch: fact claims scope_ref "g-other" but the covering grant is "g-laptop-01" (consent "annex-b")`},
		{"a consent reference is escaped", &Refusal{
			Subject: host("laptop-01"), Predicate: "mfa.enforced", Rule: RulePredicateNotGranted,
			Grants: []string{"g-1"}, Consents: []string{"a\"b"},
		}, `refused host "laptop-01" mfa.enforced: predicate-not-granted: grant "g-1" names the subject but does not list this predicate (consent "a\"b")`},
		{"unknown rule", &Refusal{
			Subject: host("x"), Predicate: "p", Rule: "made-up",
		}, `refused host "x" p: made-up: unknown rule`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.ref.String(); got != tc.want {
				t.Fatalf("got  %s\nwant %s", got, tc.want)
			}
		})
	}
}

func TestAuthorizeCarriesConsent(t *testing.T) {
	s := parseFixture(t, "valid-consent-ref.yaml")
	g, ref := s.Authorize(host("laptop-01"), "disk_encryption.enabled")
	if ref != nil {
		t.Fatal(ref)
	}
	got, ok := g.Consent()
	if !ok || got != "Annex B to the MSA dated 2026-01-15" {
		t.Fatalf("covering grant consent = %q, %v", got, ok)
	}
	// The returned grant must not alias the scope's own storage, or a
	// collector could rewrite the authorization it was handed.
	*g.ConsentRef = "tampered"
	if *s.Grants[0].ConsentRef != "Annex B to the MSA dated 2026-01-15" {
		t.Fatal("Authorize exposed the scope's consent reference")
	}
	// A grant with no consent reference authorizes collection just the same.
	plain, ref := s.Authorize(host("laptop-03"), "firewall.enabled")
	if ref != nil {
		t.Fatal(ref)
	}
	if _, ok := plain.Consent(); ok {
		t.Error("a grant with no consent_ref reported one")
	}
}

func TestRefusalCarriesConsent(t *testing.T) {
	s := parseFixture(t, "valid-consent-ref.yaml")
	// A predicate not granted: the refusal names every grant for the
	// subject and the consent each one was authorized under.
	_, ref := s.Authorize(host("laptop-02"), "mfa.enforced")
	if ref == nil || ref.Rule != RulePredicateNotGranted {
		t.Fatalf("refusal = %+v", ref)
	}
	if len(ref.Grants) != len(ref.Consents) {
		t.Fatalf("Consents is not parallel to Grants: %+v", ref)
	}
	for i, c := range ref.Consents {
		if c != "auth-2026-0114-rk" {
			t.Errorf("Consents[%d] = %q", i, c)
		}
	}
	// A subject nothing names has no grant and therefore no consent.
	_, ref = s.Authorize(host("laptop-99"), "os.version")
	if ref == nil || ref.Rule != RuleSubjectNotGranted {
		t.Fatalf("refusal = %+v", ref)
	}
	if len(ref.Grants) != 0 || len(ref.Consents) != 0 {
		t.Errorf("an ungranted subject reported grants or consents: %+v", ref)
	}
	// A scope_ref mismatch names the covering grant's consent.
	f := testFact(host("laptop-01"), "disk_encryption.enabled", "g-wrong")
	ref = s.Check(f)
	if ref == nil || ref.Rule != RuleScopeRefMismatch {
		t.Fatalf("refusal = %+v", ref)
	}
	if len(ref.Consents) != 1 || ref.Consents[0] != "Annex B to the MSA dated 2026-01-15" {
		t.Errorf("consents = %q", ref.Consents)
	}
}
