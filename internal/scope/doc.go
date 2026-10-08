// Package scope parses scope.yaml and enforces it.
//
// A scope is the client's written authorization for collection: a list of
// grants, each naming one subject exactly and the predicates that may be
// collected for that subject. The grant id is what a fact's scope_ref refers
// to. There are no wildcards, no patterns and no global allowlists: a subject
// that is not named is not in scope, which is the safe failure for a consent
// mechanism.
//
// Enforcement is a hard gate, not a warning. Authorize answers whether a
// subject and predicate pair is covered and by which grant, so a collector
// can decide what to collect before doing any work. Check is the gate the
// collect command runs on every fact a collector emits: the pair must be
// covered and the fact's scope_ref must name the covering grant. A refusal
// says which rule failed and which grant would have had to cover the fact,
// so the refusal log reads as an audit trail rather than a count.
//
// Validation makes the authorizing grant unique: two grants may name the
// same subject with different predicates, but no subject and predicate pair
// may be granted twice. The result is that scope_ref is deterministic.
//
// A grant may carry an optional consent_ref naming the instrument that
// authorized it. attest never resolves it; it is an opaque reference an
// auditor follows back to signed paperwork. Authorize returns it on the
// covering grant, so a collector can record which consent permitted a fact,
// and a Refusal carries it alongside the grant it names, so a refusal reads
// as an audit trail to someone holding the instrument rather than the scope
// file. Omitting the key is allowed; writing it empty is an error, because a
// generator that loses the reference should fail rather than record that
// there was no consent.
//
// Parsing is strict: unknown fields, duplicate keys, wrong types, a second
// YAML document and files over 1 MiB are all errors, and a parsed scope
// always satisfies Validate.
package scope
