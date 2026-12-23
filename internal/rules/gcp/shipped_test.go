package gcp

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/theHabesa1/syscadence/detections"
	"github.com/theHabesa1/syscadence/internal/rules"
)

// TestShippedRules compiles the real rules. Every rule about verdicts or Google
// Cloud has to have a policy, and all others are refused by the name of their
// source.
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
		if _, ours := sources[s.Rule.Source]; ours {
			t.Errorf("%s has no Google Cloud form: %s", s.Rule.Path, s.Reason)
		} else if !strings.Contains(s.Reason, string(s.Rule.Source)) {
			t.Errorf("%s: the reason does not name the source: %s", s.Rule.Path, s.Reason)
		}
	}
	if len(rep.Compiled) == 0 {
		t.Fatal("no rule was compiled")
	}
	for _, a := range arts {
		if a.Path == ManifestFile {
			continue
		}
		var p policy
		if err := json.Unmarshal(a.Content, &p); err != nil {
			t.Fatalf("%s: %v", a.Path, err)
		}
		// The limit is 10,240 bytes, and 8,192 characters.
		if n := len(p.Documentation.Content); n > 10240 {
			t.Errorf("%s: documentation has %d bytes", a.Path, n)
		}
	}
}
