package fact

import "encoding/json"

// Class is the closed set of fact classes. v0.1 accepts exactly one value and
// Validate rejects every other string.
type Class string

// ClassObservation marks a fact a machine reported about its own state.
const ClassObservation Class = "observation"

// Method is the closed set of ways a fact's value was obtained.
type Method string

const (
	// MethodCommand means the collector ran a command and parsed its output.
	// source.detail carries the exact command.
	MethodCommand Method = "command"
	// MethodAPI means the collector queried an API. source.detail carries the
	// endpoint or query, never a credential.
	MethodAPI Method = "api"
)

// Limits enforced by Parse and Validate. They exist so that a malformed or
// hostile input cannot make the program allocate without bound, and so that
// facts stay human-readable: a value is a scalar or a small object, never a
// blob.
const (
	// MaxLineBytes is the longest JSONL line Parse accepts.
	MaxLineBytes = 64 << 10
	// MaxValueBytes caps the compact encoding of value.
	MaxValueBytes = 1024
	// MaxValueMembers caps the number of members in an object value, counting
	// nested members.
	MaxValueMembers = 32
	// MaxValueDepth caps object nesting in value: an object of scalars is
	// depth 1, an object holding an object of scalars is depth 2.
	MaxValueDepth = 2
	// MaxDetailBytes caps source.detail.
	MaxDetailBytes = 1024
	// MaxIdentifierBytes caps subject.identifier.
	MaxIdentifierBytes = 256
	// MaxNameBytes caps collector.name, subject.type and scope_ref.
	MaxNameBytes = 64
	// MaxVersionBytes caps collector.version.
	MaxVersionBytes = 32
	// MaxErrors caps the number of line errors Parse collects before it
	// stops reading.
	MaxErrors = 1000
)

// Fact is one line of a facts file, exactly as SPEC.md defines it.
type Fact struct {
	// ID is "f-" followed by a lowercase canonical UUIDv7.
	ID string `json:"id"`
	// Class is the fact class; v0.1 accepts only ClassObservation.
	Class Class `json:"class"`
	// ObservedAt is an RFC3339 UTC timestamp of the exact form
	// YYYY-MM-DDTHH:MM:SSZ. See ParseTimestamp.
	ObservedAt string `json:"observed_at"`
	// Collector names the collector that produced the fact.
	Collector Collector `json:"collector"`
	// Subject is the thing the fact is about.
	Subject Subject `json:"subject"`
	// Predicate is a registered predicate name such as disk_encryption.enabled.
	Predicate string `json:"predicate"`
	// Value is a JSON scalar or a small object, held as written. Validate
	// checks it against the registry type for Predicate.
	Value json.RawMessage `json:"value"`
	// Source records how the value was obtained.
	Source Source `json:"source"`
	// ScopeRef is the id of the scope grant that authorized the fact.
	ScopeRef string `json:"scope_ref"`
}

// Collector names the collector that produced a fact.
type Collector struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// Subject is the thing a fact is about. Subjects compare by exact string
// equality on both fields; scope enforcement relies on that.
type Subject struct {
	Type       string `json:"type"       yaml:"type"`
	Identifier string `json:"identifier" yaml:"identifier"`
}

// Source records how a fact's value was obtained.
type Source struct {
	Method Method `json:"method"`
	Detail string `json:"detail"`
}
