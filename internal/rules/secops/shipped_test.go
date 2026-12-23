package secops

import (
	"strings"
	"testing"

	"github.com/theHabesa1/syscadence/detections"
	"github.com/theHabesa1/syscadence/internal/rules"
	"github.com/theHabesa1/syscadence/internal/rules/gcp/ruleutil"
)

func shipped(t *testing.T) []*rules.Rule {
	t.Helper()
	rs, err := rules.Load(detections.FS)
	if err != nil {
		t.Fatal(err)
	}
	return rs
}

func TestShippedRules(t *testing.T) {
	arts, rep, err := rules.Compile(shipped(t), New())
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range rep.Skipped {
		t.Errorf("%s has no YARA-L form: %s", s.Rule.Path, s.Reason)
	}
	// The manifest and one file for each rule.
	if len(arts) != len(rep.Compiled)+1 {
		t.Errorf("%d files for %d rules", len(arts), len(rep.Compiled))
	}
}

func leaves(e rules.Expr) []rules.Expr {
	var out []rules.Expr
	for _, sub := range append(append([]rules.Expr{}, e.All...), e.Any...) {
		out = append(out, leaves(sub)...)
	}
	if e.Not != nil {
		out = append(out, leaves(*e.Not)...)
	}
	if e.Field != "" {
		out = append(out, e)
	}
	return out
}

// TestShippedComparisons applies every text comparison of the shipped rules to
// the example events of the same rule. The YARA-L has to give the answer of the
// reference evaluator.
func TestShippedComparisons(t *testing.T) {
	compared := 0
	for _, r := range shipped(t) {
		for _, e := range leaves(r.Match) {
			f := sources[r.Source].fields[e.Field]
			if e.Op == rules.OpExists || (f.kind != kindText && f.kind != kindProgram && f.kind != kindURL) {
				continue
			}
			vals, err := ruleutil.Operands(e)
			if err != nil {
				t.Fatal(err)
			}
			got, err := sources[r.Source].leaf(e)
			if err != nil {
				t.Fatalf("%s: %v", r.Path, err)
			}
			matches := comparison(t, got)
			for _, tc := range r.Tests {
				for _, ev := range tc.Events {
					v, ok := ev[e.Field]
					if !ok {
						continue
					}
					compared++
					if want := ruleutil.Eval(e.Op, vals, v); matches(v) != want {
						t.Errorf("%s: %q gives %v, want %v\n%s", r.Path, v, !want, want, got)
					}
				}
			}
		}
	}
	if compared < 100 {
		t.Errorf("only %d values were compared", compared)
	}
}

// comparison also understands the plain form field = "value" nocase.
func comparison(t *testing.T, s string) func(string) bool {
	t.Helper()
	_, value, ok := strings.Cut(s, ` = "`)
	value, plain := strings.CutSuffix(value, `" nocase`)
	if !ok || !plain {
		return evaluator(t, s)
	}
	value = strings.NewReplacer(`\\`, `\`, `\"`, `"`).Replace(value)
	return func(field string) bool { return strings.EqualFold(field, value) }
}
