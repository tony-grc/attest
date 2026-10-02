package fact

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeCredential is the planted credential in testdata/facts/redaction.jsonl.
const fakeCredential = "FAKE-CREDENTIAL-attest-redaction-test-0b8f2e71"

// TestRedactionPlantedCredentialNeverReachesOutput is the test SPEC.md
// requires: a planted fake credential, read from the environment the way a
// collector would read it, never appears in any output file.
func TestRedactionPlantedCredentialNeverReachesOutput(t *testing.T) {
	t.Setenv("ATTEST_TEST_FAKE_CREDENTIAL", fakeCredential)
	r := NewRedactor(os.Getenv("ATTEST_TEST_FAKE_CREDENTIAL"))

	facts, err := Parse(bytes.NewReader(readFixture(t, "redaction.jsonl")))
	if err != nil || len(facts) != 3 {
		t.Fatalf("fixture: facts=%d err=%v", len(facts), err)
	}

	// Non-vacuity: without the redactor the credential does reach the output,
	// so the assertions below can fail.
	var unredacted bytes.Buffer
	if err := Write(&unredacted, facts, nil); err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(unredacted.Bytes(), []byte(fakeCredential)) {
		t.Fatal("fixture does not carry the credential; the test proves nothing")
	}

	// A parse error that would echo the input: the credential planted where
	// an error message quotes the field.
	badLine := strings.Replace(validLine, "disk_encryption.enabled", "x."+fakeCredential, 1)
	_, perr := Parse(strings.NewReader(badLine))
	if perr == nil || !strings.Contains(perr.Error(), fakeCredential) {
		t.Fatalf("unredacted error does not carry the credential: %v", perr)
	}

	dir := t.TempDir()
	outputs := map[string][]byte{}

	var factsOut bytes.Buffer
	if err := Write(&factsOut, facts, r); err != nil {
		t.Fatal(err)
	}
	outputs["facts.jsonl"] = factsOut.Bytes()
	outputs["errors.log"] = []byte(r.RedactError(perr).Error() + "\n")
	outputs["review.txt"] = []byte(r.Redact("refused: " + facts[0].Source.Detail + "\n"))
	for name, data := range outputs {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	var checked int
	walk := func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		checked++
		if bytes.Contains(data, []byte(fakeCredential)) {
			t.Errorf("%s contains the planted credential:\n%s", d.Name(), data)
		}
		if !bytes.Contains(data, []byte(Redacted)) {
			t.Errorf("%s carries no redaction marker, so the secret was not where the test planted it", d.Name())
		}
		return nil
	}
	if err := filepath.WalkDir(dir, walk); err != nil {
		t.Fatal(err)
	}
	if checked != len(outputs) {
		t.Fatalf("checked %d files, want %d", checked, len(outputs))
	}

	// The redacted facts file is still a valid facts file.
	again, err := Parse(bytes.NewReader(outputs["facts.jsonl"]))
	if err != nil || len(again) != 3 {
		t.Fatalf("redacted output: facts=%d err=%v", len(again), err)
	}
}

func TestRedact(t *testing.T) {
	cases := []struct {
		name    string
		secrets []string
		in      string
		want    string
	}{
		{"no secrets", nil, "hello", "hello"},
		{"empty secret ignored", []string{""}, "hello", "hello"},
		{"absent", []string{"s3cret"}, "hello", "hello"},
		{"one occurrence", []string{"s3cret"}, "token=s3cret;", "token=[REDACTED];"},
		{"many occurrences", []string{"s3cret"}, "s3cret s3cret", "[REDACTED] [REDACTED]"},
		{"whole string", []string{"s3cret"}, "s3cret", "[REDACTED]"},
		{"longest first", []string{"abc", "abcdef"}, "xabcdefx", "x[REDACTED]x"},
		{"longest first regardless of argument order", []string{"abcdef", "abc"}, "xabcdefx", "x[REDACTED]x"},
		{"two different secrets", []string{"alpha", "beta"}, "alpha-beta", "[REDACTED]-[REDACTED]"},
		{"duplicates collapse", []string{"a1b2", "a1b2"}, "a1b2", "[REDACTED]"},
		{"secret formed across a replacement boundary", []string{"D]xy", "ab"}, "abxy", "[REDACTED]"},
		{"secret inside the marker itself", []string{"REDACT"}, "hello REDACT", ""},
		{"empty input", []string{"s3cret"}, "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := NewRedactor(tc.secrets...)
			got := r.Redact(tc.in)
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
			for _, s := range tc.secrets {
				if s != "" && strings.Contains(got, s) {
					t.Fatalf("output %q still contains %q", got, s)
				}
			}
		})
	}
}

func TestRedactNilReceiver(t *testing.T) {
	var r *Redactor
	if got := r.Redact("x"); got != "x" {
		t.Fatalf("got %q", got)
	}
	f := validFact()
	if got := r.RedactFact(f); got.ID != f.ID {
		t.Fatal("nil receiver changed the fact")
	}
	err := errors.New("e")
	if got := r.RedactError(err); got != err { //nolint:errorlint // identity is the point
		t.Fatal("nil receiver changed the error")
	}
	if r.contains("anything") {
		t.Fatal("nil receiver contains")
	}
}

func TestRedactFactCoversEveryStringField(t *testing.T) {
	const s = "TOPSECRET-9f8e7d"
	r := NewRedactor(s)
	f := validFact()
	f.ID = "f-" + s
	f.Class = Class(s)
	f.ObservedAt = s
	f.Collector = Collector{Name: s, Version: s}
	f.Subject = Subject{Type: s, Identifier: "host-" + s}
	f.Predicate = "p." + s
	f.Value = json.RawMessage(`{"` + s + `":"` + s + `","nested":{"k":"v ` + s + `"},"list":["` + s + `"]}`)
	f.Source = Source{Method: Method(s), Detail: "curl -H 'Authorization: Bearer " + s + "'"}
	f.ScopeRef = s

	got := r.RedactFact(f)
	b, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(b, []byte(s)) {
		t.Fatalf("secret survived: %s", b)
	}
	if got.Source.Detail != "curl -H 'Authorization: Bearer [REDACTED]'" {
		t.Fatalf("detail = %q", got.Source.Detail)
	}
	want := `{"[REDACTED]":"[REDACTED]","list":["[REDACTED]"],"nested":{"k":"v [REDACTED]"}}`
	if string(got.Value) != want {
		t.Fatalf("value = %s, want %s", got.Value, want)
	}
	// The original is untouched.
	if f.Source.Detail == got.Source.Detail {
		t.Fatal("RedactFact mutated its argument")
	}
}

func TestRedactFactInvalidValueIsRedactedAsText(t *testing.T) {
	const s = "TOPSECRET-9f8e7d"
	r := NewRedactor(s)
	f := validFact()
	f.Value = json.RawMessage(`{"unterminated": "` + s)
	got := r.RedactFact(f)
	if bytes.Contains(got.Value, []byte(s)) {
		t.Fatalf("secret survived in invalid value: %s", got.Value)
	}
	f.Value = nil
	if got := r.RedactFact(f); got.Value != nil {
		t.Fatal("nil value changed")
	}
}

func TestRedactValueKeyCollisionIsDeterministic(t *testing.T) {
	r := NewRedactor("k1", "k2")
	f := validFact()
	f.Value = json.RawMessage(`{"k1":"first","k2":"second"}`)
	var last string
	for i := 0; i < 50; i++ {
		got := string(r.RedactFact(f).Value)
		if last != "" && got != last {
			t.Fatalf("nondeterministic: %s vs %s", got, last)
		}
		last = got
	}
	if last != `{"[REDACTED]":"second"}` {
		t.Fatalf("got %s", last)
	}
}

func TestRedactError(t *testing.T) {
	r := NewRedactor("hunter2-long")
	orig := fmt.Errorf("auth failed for token hunter2-long: %w", os.ErrPermission)
	got := r.RedactError(orig)
	if got.Error() != "auth failed for token [REDACTED]: permission denied" {
		t.Fatalf("got %q", got.Error())
	}
	if errors.Is(got, os.ErrPermission) {
		t.Fatal("redacted error unwraps to the original chain")
	}
	if r.RedactError(nil) != nil {
		t.Fatal("nil error")
	}
	if NewRedactor().RedactError(orig) != orig { //nolint:errorlint // identity is the point
		t.Fatal("redactor with no secrets should return the error unchanged")
	}
}

func TestWriteRefusesSecretThatSurvivesRedaction(t *testing.T) {
	// A numeric credential cannot be redacted inside a number. Write must
	// refuse rather than emit it.
	f := validFact()
	f.Predicate = "admin_users.count"
	f.Value = json.RawMessage(`4815162342`)
	r := NewRedactor("4815162342")
	var out bytes.Buffer
	err := Write(&out, []Fact{f}, r)
	if !errors.Is(err, ErrSecretInFact) {
		t.Fatalf("err = %v, want ErrSecretInFact", err)
	}
	if out.Len() != 0 {
		t.Fatalf("output written: %s", out.String())
	}
}

func TestWriteWithRedactorKeepsFactsValid(t *testing.T) {
	facts, _ := Parse(bytes.NewReader(readFixture(t, "valid.jsonl")))
	var out bytes.Buffer
	if err := Write(&out, facts, NewRedactor("not-present-anywhere")); err != nil {
		t.Fatal(err)
	}
	var plain bytes.Buffer
	if err := Write(&plain, facts, nil); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out.Bytes(), plain.Bytes()) {
		t.Fatal("a redactor with absent secrets changed the output")
	}
}
