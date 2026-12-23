package sigma

import (
	"testing"

	"github.com/theHabesa1/syscadence/detections"
	"github.com/theHabesa1/syscadence/internal/rules"
)

// TestShippedRules evaluates every generated detection on the example events of
// its rule. The answer has to be the one of the reference evaluator.
func TestShippedRules(t *testing.T) {
	rs, err := rules.Load(detections.FS)
	if err != nil {
		t.Fatal(err)
	}
	_, rep, err := rules.Compile(rs, New())
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range rep.Skipped {
		t.Errorf("%s has no Sigma form: %s", s.Rule.Path, s.Reason)
	}
	ids := map[string]string{}
	for _, r := range rep.Compiled {
		if r.Match.IsZero() || r.Native[Name] != "" {
			continue
		}
		text, err := New().Query(r)
		if err != nil {
			t.Fatal(err)
		}
		docs, err := decodeAll(text)
		if err != nil {
			t.Fatalf("%s: %v", r.Path, err)
		}
		for _, d := range docs {
			id := d["id"].(string)
			if other, dup := ids[id]; dup {
				t.Errorf("%s and %s share the id %s", r.Path, other, id)
			}
			ids[id] = r.Path
		}
		m, err := rules.NewMatcher(r)
		if err != nil {
			t.Fatal(err)
		}
		det := docs[0]["detection"].(map[string]any)
		for _, tc := range r.Tests {
			for _, ev := range tc.Events {
				if got, want := evalDetection(det, record(r.Source, ev)), m.Match(ev); got != want {
					t.Errorf("%s: %v on %v, want %v\n%s", r.Path, got, ev, want, text)
				}
			}
		}
	}
}
