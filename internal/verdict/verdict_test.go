package verdict

import (
	"encoding/json"
	"slices"
	"testing"
	"time"
)

func TestFinish(t *testing.T) {
	v := Verdict{Signals: []Signal{{ID: "a", Attack: []string{"T1059", "T1046"}}, {ID: "b", Attack: []string{"T1046"}}}}
	v.Finish()
	if v.Schema != Schema || v.Vendor != Vendor || v.EventKind != EventKind {
		t.Error("constant fields are missing")
	}
	if !slices.Equal(v.Attack, []string{"T1046", "T1059"}) || !slices.Equal(v.SignalIDs(), []string{"a", "b"}) {
		t.Errorf("attack %v, ids %v", v.Attack, v.SignalIDs())
	}
}

// SIEM rules in the field refer to these names. Renaming one breaks them
// silently, so a change here needs a new schema version.
func TestFieldNamesAreAContract(t *testing.T) {
	v := Verdict{FirstSeen: time.Unix(1, 0), Signals: []Signal{{ID: "x"}}}
	v.Finish()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"schema", "vendor", "event_kind", "id", "revision", "session_id", "class", "severity", "score",
		"agent_score", "offensive_score", "title", "summary", "first_seen", "last_seen", "emitted_at", "host", "signals", "metrics"} {
		if _, ok := m[f]; !ok {
			t.Errorf("field %s is missing", f)
		}
	}
	if Critical.Rank() <= High.Rank() || High.Rank() <= Medium.Rank() || Severity("x").Rank() != 0 {
		t.Error("severity order")
	}
}
