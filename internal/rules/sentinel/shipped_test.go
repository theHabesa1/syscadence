package sentinel

import (
	"testing"

	"github.com/theHabesa1/syscadence/detections"
	"github.com/theHabesa1/syscadence/internal/rules"
)

// TestShippedRules compiles the real rules. All of them have a Sentinel form
// today; a new rule without one should be a decision and not an accident.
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
		t.Errorf("%s has no Sentinel form: %s", s.Rule.Path, s.Reason)
	}
	// One template for all rules and one YAML file for each.
	if len(arts) != len(rep.Compiled)+1 {
		t.Errorf("%d files for %d rules", len(arts), len(rep.Compiled))
	}
}
