package fact

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestValidateValid(t *testing.T) {
	f := validFact()
	if err := Validate(&f); err != nil {
		t.Fatalf("valid fact rejected: %v", err)
	}
}

func TestValidateNil(t *testing.T) {
	err := Validate(nil)
	if err == nil || !strings.Contains(err.Error(), "fact: is nil") {
		t.Fatalf("got %v", err)
	}
}

func TestValidateFields(t *testing.T) {
	cases := []struct {
		name     string
		mutate   func(f *Fact)
		field    string
		contains string
	}{
		{"id prefix", func(f *Fact) { f.ID = "g-0199b7a4-5c1e-7d3a-9f2b-4e8c1a7d2b61" }, "id", `must start with "f-"`},
		{"id empty", func(f *Fact) { f.ID = "" }, "id", `must start with "f-"`},
		{"id uppercase", func(f *Fact) { f.ID = "f-0199B7A4-5c1e-7d3a-9f2b-4e8c1a7d2b61" }, "id", "lowercase canonical UUID"},
		{"id non hex", func(f *Fact) { f.ID = "f-0199b7g4-5c1e-7d3a-9f2b-4e8c1a7d2b61" }, "id", "lowercase canonical UUID"},
		{"id version 4", func(f *Fact) { f.ID = "f-0199b7a4-5c1e-4d3a-9f2b-4e8c1a7d2b61" }, "id", "version 7"},
		{"id variant", func(f *Fact) { f.ID = "f-0199b7a4-5c1e-7d3a-7f2b-4e8c1a7d2b61" }, "id", "variant"},
		{"id too short", func(f *Fact) { f.ID = "f-0199b7a4-5c1e-7d3a-9f2b-4e8c1a7d2b6" }, "id", "8-4-4-4-12"},
		{"id too long", func(f *Fact) { f.ID = "f-0199b7a4-5c1e-7d3a-9f2b-4e8c1a7d2b611" }, "id", "8-4-4-4-12"},
		{"id misplaced hyphen", func(f *Fact) { f.ID = "f-0199b7a45-c1e-7d3a-9f2b-4e8c1a7d2b61" }, "id", "8-4-4-4-12"},
		{"class document", func(f *Fact) { f.Class = "document" }, "class", `accepts only "observation"`},
		{"class assertion", func(f *Fact) { f.Class = "assertion" }, "class", `accepts only "observation"`},
		{"class empty", func(f *Fact) { f.Class = "" }, "class", `"" is not an accepted class`},
		{"observed_at offset", func(f *Fact) { f.ObservedAt = "2026-10-02T21:15:04+00:00" }, "observed_at", "YYYY-MM-DDTHH:MM:SSZ"},
		{"observed_at fraction", func(f *Fact) { f.ObservedAt = "2026-10-02T21:15:04.5Z" }, "observed_at", "YYYY-MM-DDTHH:MM:SSZ"},
		{"observed_at empty", func(f *Fact) { f.ObservedAt = "" }, "observed_at", "YYYY-MM-DDTHH:MM:SSZ"},
		{"collector name empty", func(f *Fact) { f.Collector.Name = "" }, "collector.name", "must not be empty"},
		{"collector name uppercase", func(f *Fact) { f.Collector.Name = "Localhost" }, "collector.name", "lowercase"},
		{"collector name leading digit", func(f *Fact) { f.Collector.Name = "1host" }, "collector.name", "starting with a letter"},
		{"collector name too long", func(f *Fact) { f.Collector.Name = strings.Repeat("a", MaxNameBytes+1) }, "collector.name", "exceeds 64 bytes"},
		{"collector version empty", func(f *Fact) { f.Collector.Version = "" }, "collector.version", "must not be empty"},
		{"collector version too long", func(f *Fact) { f.Collector.Version = strings.Repeat("1", MaxVersionBytes+1) }, "collector.version", "exceeds 32 bytes"},
		{"subject type empty", func(f *Fact) { f.Subject.Type = "" }, "subject.type", "must not be empty"},
		{"subject type space", func(f *Fact) { f.Subject.Type = "mobile device" }, "subject.type", "lowercase"},
		{"subject identifier empty", func(f *Fact) { f.Subject.Identifier = "" }, "subject.identifier", "must not be empty"},
		{"subject identifier control", func(f *Fact) { f.Subject.Identifier = "laptop\x00" }, "subject.identifier", "control characters"},
		{"subject identifier newline", func(f *Fact) { f.Subject.Identifier = "laptop\n01" }, "subject.identifier", "control characters"},
		{"subject identifier trailing space", func(f *Fact) { f.Subject.Identifier = "laptop-01 " }, "subject.identifier", "leading or trailing whitespace"},
		{"subject identifier too long", func(f *Fact) { f.Subject.Identifier = strings.Repeat("a", MaxIdentifierBytes+1) }, "subject.identifier", "exceeds 256 bytes"},
		{"subject identifier invalid utf8", func(f *Fact) { f.Subject.Identifier = "lap\xfftop" }, "subject.identifier", "not valid UTF-8"},
		{"predicate unknown", func(f *Fact) { f.Predicate = "disk_encryption.enabld" }, "predicate", "is not in the registry"},
		{"predicate empty", func(f *Fact) { f.Predicate = "" }, "predicate", `"" is not in the registry`},
		{"predicate long is truncated in the message", func(f *Fact) { f.Predicate = strings.Repeat("p", 200) }, "predicate", strings.Repeat("p", 64) + "..."},
		{"value missing", func(f *Fact) { f.Value = nil }, "value", "missing"},
		{"value null", func(f *Fact) { f.Value = json.RawMessage(`null`) }, "value", "null is not allowed"},
		{"value array", func(f *Fact) { f.Value = json.RawMessage(`[true]`) }, "value", "arrays are not allowed"},
		{"value invalid json", func(f *Fact) { f.Value = json.RawMessage(`{`) }, "value", "is not valid JSON"},
		{"value trailing", func(f *Fact) { f.Value = json.RawMessage(`true false`) }, "value", "is not valid JSON"},
		{"value too large", func(f *Fact) {
			f.Predicate = "os.version"
			f.Value = json.RawMessage(`"` + strings.Repeat("v", MaxValueBytes) + `"`)
		}, "value", "exceeds 1024 bytes"},
		{"value wrong type for boolean", func(f *Fact) { f.Value = json.RawMessage(`"true"`) }, "value", "expects a boolean, got string"},
		{"value object for boolean", func(f *Fact) { f.Value = json.RawMessage(`{"on":true}`) }, "value", "expects a boolean, got object"},
		{"value float for integer", func(f *Fact) {
			f.Predicate = "admin_users.count"
			f.Value = json.RawMessage(`1.5`)
		}, "value", "not a 64-bit integer"},
		{"value exponent for integer", func(f *Fact) {
			f.Predicate = "admin_users.count"
			f.Value = json.RawMessage(`1e2`)
		}, "value", "not a 64-bit integer"},
		{"value overflow for integer", func(f *Fact) {
			f.Predicate = "admin_users.count"
			f.Value = json.RawMessage(`99999999999999999999`)
		}, "value", "not a 64-bit integer"},
		{"method empty", func(f *Fact) { f.Source.Method = "" }, "source.method", "not an accepted method"},
		{"method document", func(f *Fact) { f.Source.Method = "document" }, "source.method", "not an accepted method"},
		{"method assertion", func(f *Fact) { f.Source.Method = "assertion" }, "source.method", "not an accepted method"},
		{"detail empty", func(f *Fact) { f.Source.Detail = "" }, "source.detail", "must not be empty"},
		{"detail too long", func(f *Fact) { f.Source.Detail = strings.Repeat("a", MaxDetailBytes+1) }, "source.detail", "exceeds 1024 bytes"},
		{"detail newline", func(f *Fact) { f.Source.Detail = "a\nb" }, "source.detail", "control characters"},
		{"scope_ref empty", func(f *Fact) { f.ScopeRef = "" }, "scope_ref", "must not be empty"},
		{"scope_ref space", func(f *Fact) { f.ScopeRef = "g laptop" }, "scope_ref", "ASCII letters"},
		{"scope_ref leading dash", func(f *Fact) { f.ScopeRef = "-g" }, "scope_ref", "starting with a letter or digit"},
		{"scope_ref too long", func(f *Fact) { f.ScopeRef = strings.Repeat("g", MaxNameBytes+1) }, "scope_ref", "exceeds 64 bytes"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := validFact()
			tc.mutate(&f)
			err := Validate(&f)
			var errs FieldErrors
			if !errors.As(err, &errs) {
				t.Fatalf("got %T %v, want FieldErrors", err, err)
			}
			if len(errs) != 1 {
				t.Fatalf("got %d errors, want 1: %v", len(errs), errs)
			}
			if errs[0].Field != tc.field {
				t.Errorf("field %q, want %q (%v)", errs[0].Field, tc.field, errs[0])
			}
			if !strings.Contains(errs[0].Reason, tc.contains) {
				t.Errorf("reason %q does not contain %q", errs[0].Reason, tc.contains)
			}
		})
	}
}

func TestValidateAccepts(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(f *Fact)
	}{
		{"method api", func(f *Fact) { f.Source.Method = MethodAPI }},
		{"identifier with interior spaces and unicode", func(f *Fact) { f.Subject.Identifier = "Tony's MacBook Pro (Ã©)" }},
		{"identifier at the limit", func(f *Fact) { f.Subject.Identifier = strings.Repeat("a", MaxIdentifierBytes) }},
		{"detail at the limit", func(f *Fact) { f.Source.Detail = strings.Repeat("a", MaxDetailBytes) }},
		{"scope_ref with dots and underscores", func(f *Fact) { f.ScopeRef = "g.laptop_01-a" }},
		{"collector name with digits and dash", func(f *Fact) { f.Collector.Name = "mdm-v2" }},
		{"integer zero", func(f *Fact) {
			f.Predicate = "admin_users.count"
			f.Value = json.RawMessage(`0`)
		}},
		{"integer negative", func(f *Fact) {
			f.Predicate = "admin_users.count"
			f.Value = json.RawMessage(`-1`)
		}},
		{"integer max int64", func(f *Fact) {
			f.Predicate = "admin_users.count"
			f.Value = json.RawMessage(`9223372036854775807`)
		}},
		{"string value with whitespace inside raw json", func(f *Fact) {
			f.Predicate = "os.version"
			f.Value = json.RawMessage(`  "14.6.1"  `)
		}},
		{"value at the size limit", func(f *Fact) {
			f.Predicate = "os.version"
			f.Value = json.RawMessage(`"` + strings.Repeat("v", MaxValueBytes-2) + `"`)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := validFact()
			tc.mutate(&f)
			if err := Validate(&f); err != nil {
				t.Fatalf("rejected: %v", err)
			}
		})
	}
}

func TestValidateReportsEveryFailureInSchemaOrder(t *testing.T) {
	f := validFact()
	f.ScopeRef = ""
	f.Class = "x"
	f.Predicate = "nope"
	err := Validate(&f)
	var errs FieldErrors
	if !errors.As(err, &errs) {
		t.Fatalf("got %T", err)
	}
	fields := make([]string, len(errs))
	for i, e := range errs {
		fields[i] = e.Field
	}
	want := "class predicate scope_ref"
	if got := strings.Join(fields, " "); got != want {
		t.Fatalf("fields %q, want %q", got, want)
	}
	if !strings.Contains(err.Error(), "; ") {
		t.Fatalf("joined message %q", err.Error())
	}
	var fe FieldError
	if !errors.As(err, &fe) || fe.Field != "class" {
		t.Fatalf("errors.As FieldError: %v", fe)
	}
}

func TestValidateObjectValues(t *testing.T) {
	// No v0.1 predicate has an object type, so the object rules are exercised
	// against a registry entry that exists only in this test.
	obj := Predicate{Name: "test.object", Type: TypeObject}
	many := make([]string, MaxValueMembers+1)
	for i := range many {
		many[i] = `"k` + strings.Repeat("x", i%3) + string(rune('a'+i%26)) + string(rune('a'+i/26)) + `":1`
	}
	cases := []struct {
		name     string
		raw      string
		contains string
	}{
		{"flat object", `{"a":1,"b":"x","c":true}`, ""},
		{"nested to depth two", `{"a":{"b":true,"c":"x"}}`, ""},
		{"unsorted keys", `{"z":1,"a":2}`, ""},
		{"depth three", `{"a":{"b":{"c":1}}}`, "deeper than 2 levels"},
		{"empty object", `{}`, "empty object is not allowed"},
		{"empty nested object", `{"a":{}}`, "empty object is not allowed"},
		{"empty key", `{"":1}`, "keys must not be empty"},
		{"null member", `{"a":null}`, "members must not be null"},
		{"array member", `{"a":[1]}`, "members must not be arrays"},
		{"nested array member", `{"a":{"b":[1]}}`, "members must not be arrays"},
		{"too many members", `{` + strings.Join(many, ",") + `}`, "more than 32 members"},
		{"scalar for object type", `true`, "expects an object, got boolean"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateValue(json.RawMessage(tc.raw), obj, true)
			if tc.contains == "" {
				if err != nil {
					t.Fatalf("rejected: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.contains) {
				t.Fatalf("got %v, want %q", err, tc.contains)
			}
		})
	}
}

func TestValidateValueUnknownRegistryType(t *testing.T) {
	err := validateValue(json.RawMessage(`1`), Predicate{Name: "x.y", Type: "float"}, true)
	if err == nil || !strings.Contains(err.Error(), `registry type "float"`) {
		t.Fatalf("got %v", err)
	}
}

func TestParseTimestamp(t *testing.T) {
	cases := []struct {
		in   string
		ok   bool
		want time.Time
	}{
		{"2026-10-02T21:15:04Z", true, time.Date(2026, 10, 2, 21, 15, 4, 0, time.UTC)},
		{"1970-01-01T00:00:00Z", true, time.Unix(0, 0).UTC()},
		{"2026-10-02T21:15:04+00:00", false, time.Time{}},
		{"2026-10-02T14:15:04-07:00", false, time.Time{}},
		{"2026-10-02T21:15:04.000Z", false, time.Time{}},
		{"2026-10-02T21:15:04z", false, time.Time{}},
		{"2026-10-02 21:15:04Z", false, time.Time{}},
		{"2026-10-02T21:15:04", false, time.Time{}},
		{"2026-02-30T21:15:04Z", false, time.Time{}},
		{"2026-10-02T24:00:00Z", false, time.Time{}},
		{"", false, time.Time{}},
		{"not a time at all!!", false, time.Time{}},
	}
	for _, tc := range cases {
		t.Run(tc.in, func(t *testing.T) {
			got, err := ParseTimestamp(tc.in)
			if (err == nil) != tc.ok {
				t.Fatalf("err = %v, want ok=%v", err, tc.ok)
			}
			if tc.ok && !got.Equal(tc.want) {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
			if tc.ok && got.Location() != time.UTC {
				t.Fatalf("location %v, want UTC", got.Location())
			}
		})
	}
}

func TestValidateRef(t *testing.T) {
	cases := []struct {
		in string
		ok bool
	}{
		{"g-laptop-01", true},
		{"A1", true},
		{"1", true},
		{"a.b_c-d", true},
		{strings.Repeat("a", MaxNameBytes), true},
		{"", false},
		{"-a", false},
		{".a", false},
		{"a b", false},
		{"a/b", false},
		{"Ã©", false},
		{strings.Repeat("a", MaxNameBytes+1), false},
	}
	for _, tc := range cases {
		t.Run(tc.in, func(t *testing.T) {
			err := ValidateRef(tc.in)
			if (err == nil) != tc.ok {
				t.Fatalf("ValidateRef(%q) = %v, want ok=%v", tc.in, err, tc.ok)
			}
		})
	}
}

func TestSubjectValidate(t *testing.T) {
	if err := (Subject{Type: "host", Identifier: "x"}).Validate(); err != nil {
		t.Fatalf("valid subject rejected: %v", err)
	}
	err := (Subject{}).Validate()
	var errs FieldErrors
	if !errors.As(err, &errs) || len(errs) != 2 || errs[0].Field != "type" || errs[1].Field != "identifier" {
		t.Fatalf("got %v", err)
	}
}

func TestQuoteTruncatesOnRuneBoundary(t *testing.T) {
	s := strings.Repeat("Ã©", 40) // 80 bytes, 2 per rune
	got := quote(s)
	if !strings.HasSuffix(got, `..."`) {
		t.Fatalf("got %q", got)
	}
	if strings.Contains(got, `\x`) {
		t.Fatalf("cut inside a rune: %q", got)
	}
}
