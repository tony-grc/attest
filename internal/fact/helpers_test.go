package fact

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// fixture returns the path of a file under testdata/facts at the repo root.
func fixture(name string) string {
	return filepath.Join("..", "..", "testdata", "facts", name)
}

func readFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(fixture(name))
	if err != nil {
		t.Fatalf("read fixture %s: %v", name, err)
	}
	return b
}

// validFact returns a fact that passes Validate. Tests mutate copies of it.
func validFact() Fact {
	return Fact{
		ID:         "f-0199b7a4-5c1e-7d3a-9f2b-4e8c1a7d2b61",
		Class:      ClassObservation,
		ObservedAt: "2026-10-02T21:15:04Z",
		Collector:  Collector{Name: "localhost", Version: "0.1.0"},
		Subject:    Subject{Type: "host", Identifier: "laptop-01"},
		Predicate:  "disk_encryption.enabled",
		Value:      json.RawMessage(`true`),
		Source:     Source{Method: MethodCommand, Detail: "fdesetup status"},
		ScopeRef:   "g-laptop-01",
	}
}

// validLine is the canonical encoding of validFact.
const validLine = `{"class":"observation","collector":{"name":"localhost","version":"0.1.0"},"id":"f-0199b7a4-5c1e-7d3a-9f2b-4e8c1a7d2b61","observed_at":"2026-10-02T21:15:04Z","predicate":"disk_encryption.enabled","scope_ref":"g-laptop-01","source":{"detail":"fdesetup status","method":"command"},"subject":{"identifier":"laptop-01","type":"host"},"value":true}` + "\n"
