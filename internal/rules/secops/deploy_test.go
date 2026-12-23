package secops

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/theHabesa1/syscadence/internal/rules"
	"github.com/theHabesa1/syscadence/internal/sink"
)

const deployDir = "../../../deploy/secops"

// TestTerraformFollowsTheManifest checks the names that Terraform takes from
// the compiled files, and that every variable is declared and used. Terraform
// itself is not available in the tests.
func TestTerraformFollowsTheManifest(t *testing.T) {
	files, err := filepath.Glob(filepath.Join(deployDir, "*.tf"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no Terraform in %s: %v", deployDir, err)
	}
	var b strings.Builder
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		b.Write(data)
	}
	tf := b.String()
	if !strings.Contains(tf, "../../compiled/"+Name) || !strings.Contains(tf, ManifestFile) {
		t.Errorf("the Terraform does not read compiled/%s/%s", Name, ManifestFile)
	}

	declared := map[string]bool{}
	for _, m := range regexp.MustCompile(`(?m)^variable "(\w+)"`).FindAllStringSubmatch(tf, -1) {
		declared[m[1]] = false
	}
	for _, m := range regexp.MustCompile(`var\.(\w+)`).FindAllStringSubmatch(tf, -1) {
		if _, ok := declared[m[1]]; !ok {
			t.Errorf("var.%s is not declared", m[1])
		}
		declared[m[1]] = true
	}
	for v, used := range declared {
		if !used {
			t.Errorf("variable %s has no effect", v)
		}
	}

	arts, _, err := rules.Compile(shipped(t), New())
	if err != nil {
		t.Fatal(err)
	}
	var doc struct{ Rules []map[string]string }
	for _, a := range arts {
		if a.Path == ManifestFile {
			if err := json.Unmarshal(a.Content, &doc); err != nil {
				t.Fatal(err)
			}
		}
	}
	if len(doc.Rules) == 0 {
		t.Fatal("the manifest lists no rules")
	}
	for _, m := range regexp.MustCompile(`(?:each\.value|\br)\.(\w+)`).FindAllStringSubmatch(tf, -1) {
		if doc.Rules[0][m[1]] == "" {
			t.Errorf("the manifest has no %q", m[1])
		}
	}
	// LIVE is refused for a rule with a match section, and the others are
	// refused or deprecated for a rule without one.
	for _, r := range doc.Rules {
		for _, a := range arts {
			if a.Path != r["file"] {
				continue
			}
			windowed := strings.Contains(string(a.Content), "\n  match:\n")
			if live := r["run_frequency"] == "LIVE"; live == windowed {
				t.Errorf("%s runs %s, with a window: %v", r["name"], r["run_frequency"], windowed)
			}
		}
	}
}

// TestVerdictRulesFollowTheSink checks the names our sink gives its events.
func TestVerdictRulesFollowTheSink(t *testing.T) {
	base := strings.Join(sources[rules.SourceVerdict].base, "\n")
	for _, want := range []string{sink.SecOpsVendor, sink.SecOpsEventType} {
		if !strings.Contains(base, `"`+want+`"`) {
			t.Errorf("the rules do not ask for %q:\n%s", want, base)
		}
	}
}
