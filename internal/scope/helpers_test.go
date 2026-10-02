package scope

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func fixture(name string) string {
	return filepath.Join("..", "..", "testdata", "scope", name)
}

func readFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(fixture(name))
	if err != nil {
		t.Fatalf("read fixture %s: %v", name, err)
	}
	return b
}

func parseFixture(t *testing.T, name string) *Scope {
	t.Helper()
	s, err := Parse(bytes.NewReader(readFixture(t, name)))
	if err != nil {
		t.Fatalf("parse %s: %v", name, err)
	}
	return s
}
