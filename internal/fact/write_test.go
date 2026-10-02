package fact

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestWriteCanonicalLine(t *testing.T) {
	f := validFact()
	var out bytes.Buffer
	if err := Write(&out, []Fact{f}, nil); err != nil {
		t.Fatal(err)
	}
	if out.String() != validLine {
		t.Fatalf("got  %s\nwant %s", out.String(), validLine)
	}
}

func TestWriteDoesNotEscapeHTML(t *testing.T) {
	f := validFact()
	f.Source.Detail = `grep -c "<admin>" /etc/group && echo yes`
	var out bytes.Buffer
	if err := Write(&out, []Fact{f}, nil); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `<admin>`) || !strings.Contains(out.String(), `&&`) || strings.Contains(out.String(), `\u00`) {
		t.Fatalf("html escaped: %s", out.String())
	}
}

func TestWriteSortsValueKeysAtEveryLevel(t *testing.T) {
	f := validFact()
	f.Value = json.RawMessage(`{"z": 1, "a": {"y": true, "b": "x"}, "m": -0}`)
	line, err := encode(&f)
	if err != nil {
		t.Fatal(err)
	}
	want := `"value":{"a":{"b":"x","y":true},"m":-0,"z":1}}` + "\n"
	if !strings.HasSuffix(string(line), want) {
		t.Fatalf("got %s", line)
	}
}

func TestWriteRoundTripIsIdempotent(t *testing.T) {
	for _, name := range []string{"valid.jsonl", "redaction.jsonl", "mixed.jsonl"} {
		t.Run(name, func(t *testing.T) {
			facts, _ := Parse(bytes.NewReader(readFixture(t, name)))
			var first bytes.Buffer
			if err := Write(&first, facts, nil); err != nil {
				t.Fatal(err)
			}
			again, err := Parse(bytes.NewReader(first.Bytes()))
			if err != nil {
				t.Fatalf("re-parse: %v", err)
			}
			if !reflect.DeepEqual(facts, again) {
				t.Fatalf("facts changed across a round trip\n%v\n%v", facts, again)
			}
			var second bytes.Buffer
			if err := Write(&second, again, nil); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(first.Bytes(), second.Bytes()) {
				t.Fatalf("not byte-identical\n%s\n%s", first.String(), second.String())
			}
		})
	}
}

func TestWriteRefusesInvalidFactAndWritesNothing(t *testing.T) {
	good := validFact()
	bad := validFact()
	bad.Predicate = "nope"
	var out bytes.Buffer
	err := Write(&out, []Fact{good, bad}, nil)
	if err == nil {
		t.Fatal("invalid fact written")
	}
	if !strings.HasPrefix(err.Error(), "fact 1: predicate:") {
		t.Fatalf("err = %v", err)
	}
	var errs FieldErrors
	if !errors.As(err, &errs) {
		t.Fatalf("err %T does not unwrap to FieldErrors", err)
	}
	if out.Len() != 0 {
		t.Fatalf("partial output written: %q", out.String())
	}
}

func TestWriteEmpty(t *testing.T) {
	var out bytes.Buffer
	if err := Write(&out, nil, nil); err != nil || out.Len() != 0 {
		t.Fatalf("err=%v out=%q", err, out.String())
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

func TestWriteReportsWriterError(t *testing.T) {
	err := Write(failingWriter{}, []Fact{validFact()}, nil)
	if err == nil || !strings.Contains(err.Error(), "write: disk full") {
		t.Fatalf("err = %v", err)
	}
}
