package fact

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// FuzzParse checks that no input can make Parse panic, that every fact Parse
// returns satisfies Validate, and that Write followed by Parse is idempotent.
func FuzzParse(f *testing.F) {
	entries, err := os.ReadDir(fixture(""))
	if err != nil {
		f.Fatal(err)
	}
	for _, e := range entries {
		if filepath.Ext(e.Name()) != ".jsonl" {
			continue
		}
		data, err := os.ReadFile(fixture(e.Name()))
		if err != nil {
			f.Fatal(err)
		}
		f.Add(data)
	}
	f.Add([]byte(""))
	f.Add([]byte("\n\n"))
	f.Add([]byte("{}"))
	f.Add([]byte(`{"id":1}`))
	f.Add([]byte(`{"value":{"a":{"b":{"c":1}}}}`))
	f.Add([]byte("\ufeff{}"))
	f.Add([]byte(`{"id":"f-0199b7a4-5c1e-7d3a-9f2b-4e8c1a7d2b61","class":"observation","observed_at":"2026-10-02T21:15:04Z","collector":{"name":"localhost","version":"0.1.0"},"subject":{"type":"host","identifier":"laptop-01"},"predicate":"os.version","value":"\u2028\ud83d\ude00<&>","source":{"method":"command","detail":"sw_vers"},"scope_ref":"g"}`))

	f.Fuzz(func(t *testing.T, data []byte) {
		facts, err := Parse(bytes.NewReader(data))
		var errs Errors
		if err != nil && !errors.As(err, &errs) {
			t.Fatalf("error is %T, want Errors", err)
		}
		if (err == nil) != (len(errs) == 0) {
			t.Fatalf("nil error with %d line errors", len(errs))
		}
		for i := range facts {
			if verr := Validate(&facts[i]); verr != nil {
				t.Fatalf("Parse returned an invalid fact: %v", verr)
			}
		}
		var first bytes.Buffer
		if werr := Write(&first, facts, nil); werr != nil {
			t.Fatalf("Write of parsed facts failed: %v", werr)
		}
		again, perr := Parse(bytes.NewReader(first.Bytes()))
		if perr != nil {
			t.Fatalf("re-parse of written facts failed: %v", perr)
		}
		if len(again) != len(facts) {
			t.Fatalf("re-parse returned %d facts, want %d", len(again), len(facts))
		}
		var second bytes.Buffer
		if werr := Write(&second, again, nil); werr != nil {
			t.Fatalf("second Write failed: %v", werr)
		}
		if !bytes.Equal(first.Bytes(), second.Bytes()) {
			t.Fatalf("Write is not idempotent:\n%s\n%s", first.Bytes(), second.Bytes())
		}
	})
}
