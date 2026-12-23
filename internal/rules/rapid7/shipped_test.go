package rapid7

import (
	"strings"
	"testing"

	"github.com/theHabesa1/syscadence/detections"
	"github.com/theHabesa1/syscadence/internal/rules"
)

// TestShippedRules compiles the real rules and runs each query on the rule's
// own example events. The answer has to be the one of the reference evaluator.
func TestShippedRules(t *testing.T) {
	rs, err := rules.Load(detections.FS)
	if err != nil {
		t.Fatal(err)
	}
	arts, rep, err := rules.Compile(rs, New())
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range rep.Skipped {
		t.Errorf("%s has no Rapid7 form: %s", s.Rule.Path, s.Reason)
	}
	for _, r := range rep.Compiled {
		if r.Match.IsZero() || r.Native[Name] != "" {
			continue
		}
		c, err := compile(r)
		if err != nil {
			t.Fatal(err)
		}
		m, err := rules.NewMatcher(r)
		if err != nil {
			t.Fatal(err)
		}
		for _, tc := range r.Tests {
			for _, ev := range tc.Events {
				for _, leql := range []string{c.rule.Condition.Value, c.pretty} {
					got, err := evalLEQL(leql, targets[r.Source].eventType, payload(r.Source, ev))
					if err != nil {
						t.Fatalf("%s: %v", r.Path, err)
					}
					if want := m.Match(ev); got != want {
						t.Errorf("%s: %v on %v, want %v\n%s", r.Path, got, ev, want, leql)
					}
				}
			}
		}
	}
	// 200 custom rules per organisation is the default limit of the product.
	if n := len(rep.Compiled); n > 100 {
		t.Errorf("%d rules would take most of a customer's rule limit", n)
	}
	for _, a := range arts {
		if a.Path == "rules.tf" && strings.Count(string(a.Content), "\nresource ") != len(rep.Compiled) {
			t.Error("rules.tf does not hold every rule")
		}
	}
}
