package simulate

import (
	"bytes"
	"flag"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/theHabesa1/syscadence/internal/event"
)

var update = flag.Bool("update", false, "write testdata/traces again")

const (
	tracesDir = "../../testdata/traces"
	// sampleBytes caps one committed sample. The whole folder stays below 3 MB.
	sampleBytes = 90_000
)

func TestEventsRoundTrip(t *testing.T) {
	for _, s := range Scenarios() {
		events := s.Generate(Rand(5), testStart)
		var buf bytes.Buffer
		if err := WriteEvents(&buf, events); err != nil {
			t.Fatal(err)
		}
		back, err := ReadEvents(&buf)
		if err != nil {
			t.Fatalf("%s: %v", s.Name, err)
		}
		if !reflect.DeepEqual(events, back) {
			t.Errorf("%s: events changed on the way through JSON", s.Name)
		}
	}
}

func TestReadEventsRejects(t *testing.T) {
	good := `{"time":"2026-06-01T09:00:00Z","kind":"exec","host":{},"proc":{"pid":1}}` + "\n"
	for name, line := range map[string]string{
		"not JSON":      "exec",
		"cut off":       good[:30],
		"unknown kind":  `{"time":"2026-06-01T09:00:00Z","kind":"boom","host":{},"proc":{"pid":1}}`,
		"no process":    `{"time":"2026-06-01T09:00:00Z","kind":"exec","host":{}}`,
		"no detail":     `{"time":"2026-06-01T09:00:00Z","kind":"connect","host":{},"proc":{"pid":1}}`,
		"line too long": `{"time":"` + strings.Repeat("x", maxEventLine) + `"}`,
	} {
		if _, err := ReadEvents(strings.NewReader(good + line)); err == nil || !strings.Contains(err.Error(), "line ") {
			t.Errorf("%s: error %v", name, err)
		}
	}
	if got, err := ReadEvents(strings.NewReader("\n" + good + "\n")); err != nil || len(got) != 1 {
		t.Errorf("empty lines: %d events, %v", len(got), err)
	}
}

func FuzzReadEvents(f *testing.F) {
	f.Add(`{"time":"2026-06-01T09:00:00Z","kind":"exec","host":{},"proc":{"pid":1,"argv":["id"]}}`)
	f.Add(`{"time":"2026-06-01T09:00:00Z","kind":"exit","proc":{"pid":1},"exit":{"code":1}}`)
	f.Fuzz(func(t *testing.T, in string) {
		events, err := ReadEvents(strings.NewReader(in))
		for i := range events {
			if err == nil && events[i].Validate() != nil {
				t.Fatal("an invalid event was returned")
			}
		}
	})
}

// sample is the beginning of a scenario: as many whole events as fit into
// sampleBytes.
func sample(events []event.Event) ([]byte, error) {
	var out, one bytes.Buffer
	for i := range events {
		one.Reset()
		if err := WriteEvents(&one, events[i:i+1]); err != nil {
			return nil, err
		}
		if out.Len()+one.Len() > sampleBytes {
			break
		}
		out.Write(one.Bytes())
	}
	return out.Bytes(), nil
}

// TestTraceSamples compares the committed samples with the generator, or
// writes them again with -update.
func TestTraceSamples(t *testing.T) {
	// Exponentials and logarithms can differ in the last bit between
	// architectures, which moves event times by a few nanoseconds.
	if runtime.GOARCH != "amd64" {
		t.Skip("the samples were written on amd64")
	}
	want := map[string]bool{"README.md": true}
	total := 0
	for _, s := range Scenarios() {
		data, err := sample(s.Generate(Rand(1), testStart))
		if err != nil {
			t.Fatal(err)
		}
		total += len(data)
		name := s.Name + ".jsonl"
		want[name] = true
		path := filepath.Join(tracesDir, name)
		if *update {
			if err := os.WriteFile(path, data, 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		have, err := os.ReadFile(path)
		if err != nil {
			t.Errorf("%v (run go test ./internal/simulate -run TestTraceSamples -update)", err)
			continue
		}
		// A checkout may have changed the line ends.
		if !bytes.Equal(bytes.ReplaceAll(have, []byte("\r\n"), []byte("\n")), data) {
			t.Errorf("%s is out of date (run go test ./internal/simulate -run TestTraceSamples -update)", name)
		}
	}
	if total > 3_000_000 {
		t.Errorf("the samples have %d bytes, more than 3 MB", total)
	}
	files, err := os.ReadDir(tracesDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if !want[f.Name()] {
			t.Errorf("%s belongs to no scenario", f.Name())
		}
	}
}
