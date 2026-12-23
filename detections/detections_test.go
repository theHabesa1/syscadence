package detections_test

import (
	"io/fs"
	"path"
	"slices"
	"strings"
	"testing"

	"github.com/theHabesa1/syscadence/detections"
	"github.com/theHabesa1/syscadence/internal/rules"
)

func load(t *testing.T) []*rules.Rule {
	t.Helper()
	rs, err := rules.Load(detections.FS)
	if err != nil {
		t.Fatal(err)
	}
	return rs
}

func TestRulesPassTheirOwnTests(t *testing.T) {
	for _, r := range load(t) {
		if err := r.RunTests(); err != nil {
			t.Error(err)
		}
	}
}

func TestEverySourceHasRules(t *testing.T) {
	seen := map[rules.Source]int{}
	for _, r := range load(t) {
		seen[r.Source]++
		if folder := path.Dir(r.Path); folder != string(r.Source) {
			t.Errorf("%s reads %s and belongs in that folder", r.Path, r.Source)
		}
	}
	for s := range rules.Fields {
		if seen[s] == 0 {
			t.Errorf("no rule for source %s", s)
		}
	}
}

// TestThresholdsHaveAWindowTest asks for a negative example with enough events
// of the right kind that still must not fire. Without one, a wrong count, group
// or window would go unnoticed.
func TestThresholdsHaveAWindowTest(t *testing.T) {
	for _, r := range load(t) {
		if r.Threshold == nil {
			continue
		}
		m, err := rules.NewMatcher(r)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.ContainsFunc(r.Tests, func(tc rules.Test) bool {
			n := 0
			for _, ev := range tc.Events {
				if m.Match(ev) {
					n++
				}
			}
			return !tc.Match && n >= 2
		}) {
			t.Errorf("%s: no negative test reaches the threshold logic", r.Path)
		}
	}
}

// TestExamplesUseDocumentationValues keeps real addresses, accounts and keys
// out of the repository.
func TestExamplesUseDocumentationValues(t *testing.T) {
	allowed := []string{"192.0.2.", "198.51.100.", "203.0.113."}
	for _, r := range load(t) {
		for _, tc := range r.Tests {
			for _, ev := range tc.Events {
				if ip := ev["source.ip"] + ev["cloud.source_ip"]; ip != "" &&
					!slices.ContainsFunc(allowed, func(p string) bool { return strings.HasPrefix(ip, p) }) {
					t.Errorf("%s: %s is not a documentation address", r.Path, ip)
				}
				if k := ev["cloud.credential"]; k != "" && !strings.HasPrefix(k, "AKIAIOSFODNN7EXAMPL") {
					t.Errorf("%s: the access key is not the documented example", r.Path)
				}
			}
		}
	}
}

func TestOnlyRuleFilesAreEmbedded(t *testing.T) {
	err := fs.WalkDir(detections.FS, ".", func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && path.Ext(p) != ".yaml" {
			t.Errorf("%s is not a rule", p)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}
