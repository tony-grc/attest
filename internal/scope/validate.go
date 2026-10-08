package scope

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/attesting/attest/internal/fact"
)

// FieldError is a validation failure at one path in a scope, for example
// "grants[2].predicates[0]".
type FieldError struct {
	Path   string
	Reason string
}

func (e FieldError) Error() string {
	return e.Path + ": " + e.Reason
}

// FieldErrors is every validation failure in one scope, in document order.
// Validate returns it as its error value whenever it is non-empty.
type FieldErrors []FieldError

func (es FieldErrors) Error() string {
	parts := make([]string, len(es))
	for i, e := range es {
		parts[i] = e.Error()
	}
	return "scope: " + strings.Join(parts, "; ")
}

// Unwrap exposes each field error to errors.Is and errors.As.
func (es FieldErrors) Unwrap() []error {
	out := make([]error, len(es))
	for i, e := range es {
		out[i] = e
	}
	return out
}

type coverage struct {
	subject   fact.Subject
	predicate string
}

// Validate checks the scope and reports every failure at once. It rejects a
// version other than SchemaVersion, an empty grant list, grant ids that are
// empty, malformed or repeated, malformed subjects, identifiers containing
// the wildcard characters '*' or '?', empty predicate lists, predicates not
// in the registry or repeated within a grant, any subject and predicate
// pair granted by more than one grant, and a consent_ref that is present but
// empty or otherwise not well-formed text.
func Validate(s *Scope) error {
	if s == nil {
		return FieldErrors{{Path: "scope", Reason: "is nil"}}
	}
	return s.Validate()
}

// Validate is the method form of the package Validate function.
func (s *Scope) Validate() error {
	var errs FieldErrors
	add := func(path, reason string) {
		errs = append(errs, FieldError{Path: path, Reason: reason})
	}
	if s.Version != SchemaVersion {
		add("version", fmt.Sprintf("must be %d, got %d", SchemaVersion, s.Version))
	}
	if len(s.Grants) == 0 {
		add("grants", "must name at least one grant")
	}
	ids := make(map[string]int, len(s.Grants))
	covered := make(map[coverage]int)
	for i := range s.Grants {
		g := &s.Grants[i]
		path := "grants[" + strconv.Itoa(i) + "]"
		if err := fact.ValidateRef(g.ID); err != nil {
			add(path+".id", err.Error())
		} else if first, dup := ids[g.ID]; dup {
			add(path+".id", fmt.Sprintf("%s repeats the id of grants[%d]", quote(g.ID), first))
		} else {
			ids[g.ID] = i
		}
		var subjectErrs fact.FieldErrors
		if err := g.Subject.Validate(); errors.As(err, &subjectErrs) {
			for _, e := range subjectErrs {
				add(path+".subject."+e.Field, e.Reason)
			}
		} else if strings.ContainsAny(g.Subject.Identifier, "*?") {
			add(path+".subject.identifier", "must name one subject exactly; wildcards are not supported")
		}
		if g.ConsentRef != nil {
			if err := fact.ValidateText(*g.ConsentRef, MaxConsentRefBytes); err != nil {
				reason := err.Error()
				if *g.ConsentRef == "" {
					reason = "is present but empty; omit the key instead of recording an empty consent reference"
				}
				add(path+".consent_ref", reason)
			}
		}
		if len(g.Predicates) == 0 {
			add(path+".predicates", "must list at least one predicate")
		}
		seen := make(map[string]int, len(g.Predicates))
		for k, name := range g.Predicates {
			ppath := path + ".predicates[" + strconv.Itoa(k) + "]"
			if _, ok := fact.LookupPredicate(name); !ok {
				add(ppath, quote(name)+" is not a registered predicate")
				continue
			}
			if first, dup := seen[name]; dup {
				add(ppath, fmt.Sprintf("%s repeats predicates[%d]", quote(name), first))
				continue
			}
			seen[name] = k
			key := coverage{subject: g.Subject, predicate: name}
			if other, dup := covered[key]; dup {
				add(ppath, fmt.Sprintf("%s is already granted for this subject by grants[%d] (%s)", quote(name), other, quote(s.Grants[other].ID)))
				continue
			}
			covered[key] = i
		}
	}
	if len(errs) == 0 {
		return nil
	}
	return errs
}

// quote renders a string for an error message: truncated to 64 bytes and
// Go-quoted so control characters cannot reach a terminal.
func quote(s string) string {
	if len(s) > 64 {
		cut := 64
		for cut > 0 && s[cut]&0xC0 == 0x80 {
			cut--
		}
		s = s[:cut] + "..."
	}
	return strconv.Quote(s)
}
