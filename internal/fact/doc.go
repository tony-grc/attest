// Package fact defines the v0.1 fact schema and the only paths by which facts
// enter the program as bytes (Parse) or leave it (Write).
//
// A fact is one line of JSONL. The schema is the one in SPEC.md and nothing
// more: every field is required, unknown fields are rejected, and the two
// enumerated fields (class, source.method) are closed sets. Parse reports a
// malformed line as an error for that line and keeps going, so a caller sees
// every problem in a file at once. Parse returns only facts that satisfy
// Validate.
//
// Determinism. Write emits one canonical encoding per fact: compact JSON, keys
// sorted at every level, no HTML escaping, newline terminated. Parse followed
// by Write is idempotent. observed_at is held as the string it was written
// with and validated to one exact form, so re-serialization cannot drift.
//
// Credentials. Nothing in this package reads the environment or logs. A
// Redactor removes known secret values from facts and error messages, and
// Write refuses to emit a fact that still contains one after redaction. Error
// messages quote only enumerated fields (class, source.method, predicate),
// truncated, and never echo value, source.detail or subject.identifier.
//
// The predicate registry is a Go table (registry.go) mirrored from
// docs/predicates.md; a test keeps the two in step.
package fact
