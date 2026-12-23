package gcp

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

const deployDir = "../../../deploy/gcp"

func terraform(t *testing.T) string {
	t.Helper()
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
	return b.String()
}

// TestTerraformVariables finds variables that are used and not declared, or the
// other way round. Terraform itself is not available in the tests.
func TestTerraformVariables(t *testing.T) {
	tf := terraform(t)
	declared, used := map[string]bool{}, map[string]bool{}
	for _, m := range regexp.MustCompile(`(?m)^variable "(\w+)"`).FindAllStringSubmatch(tf, -1) {
		declared[m[1]] = true
	}
	for _, m := range regexp.MustCompile(`var\.(\w+)`).FindAllStringSubmatch(tf, -1) {
		used[m[1]] = true
		if !declared[m[1]] {
			t.Errorf("var.%s is not declared", m[1])
		}
	}
	for v := range declared {
		if !used[v] {
			t.Errorf("variable %s has no effect", v)
		}
	}
}

// TestTerraformReadsThePolicies follows every path that alerts.tf takes into a
// policy file and checks that the compiler writes it.
func TestTerraformReadsThePolicies(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(deployDir, "alerts.tf"))
	if err != nil {
		t.Fatal(err)
	}
	tf := string(data)
	if !strings.Contains(tf, "../../compiled/"+Name) || !strings.Contains(tf, ManifestFile) {
		t.Errorf("alerts.tf does not read compiled/%s/%s", Name, ManifestFile)
	}
	if !strings.Contains(tf, `"`+ViewPlaceholder+`"`) {
		t.Errorf("alerts.tf does not replace %s", ViewPlaceholder)
	}
	s := samples()
	arts, err := New().Bundle([]*rules.Rule{s["verdict_filter"], s["gcp_count"]})
	if err != nil {
		t.Fatal(err)
	}
	docs := map[string]map[string]any{}
	for _, a := range arts {
		var doc map[string]any
		if err := json.Unmarshal(a.Content, &doc); err != nil {
			t.Fatal(err)
		}
		switch {
		case strings.Contains(string(a.Content), "conditionMatchedLog"):
			docs["log"] = doc
		case strings.Contains(string(a.Content), "conditionSql"):
			docs["sql"] = doc
		}
	}
	blocks := strings.Split(tf, `resource "google_monitoring_alert_policy" "`)[1:]
	if len(blocks) != 2 {
		t.Fatalf("%d alert policy resources, want log and sql", len(blocks))
	}
	for _, block := range blocks {
		name, _, _ := strings.Cut(block, `"`)
		for _, m := range regexp.MustCompile(`each\.value\.([\w.\[\]]+)`).FindAllStringSubmatch(block, -1) {
			if !hasPath(docs[name], strings.Split(strings.ReplaceAll(m[1], "[0]", ".0"), ".")) {
				t.Errorf("%s: the compiled policy has no %s", name, m[1])
			}
		}
	}
}

func hasPath(v any, path []string) bool {
	for _, key := range path {
		switch x := v.(type) {
		case map[string]any:
			next, ok := x[key]
			if !ok {
				return false
			}
			v = next
		case []any:
			if key != "0" || len(x) == 0 {
				return false
			}
			v = x[0]
		default:
			return false
		}
	}
	return true
}

// TestCadenceQueryLooksBackOneCall keeps the hand-written query within the
// rules for SQL policies: read the placeholder and never filter by time.
func TestCadenceQueryLooksBackOneCall(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(deployDir, "cadence.sql"))
	if err != nil {
		t.Fatal(err)
	}
	sql := string(data)
	if strings.Count(sql, ViewPlaceholder) != 1 || !strings.Contains(sql, "LAG(seen_at)") {
		t.Errorf("the query has to read %s once and use LAG", ViewPlaceholder)
	}
	if regexp.MustCompile(`(?i)CURRENT_TIMESTAMP|WHERE\s+timestamp|AND\s+timestamp`).MatchString(sql) {
		t.Error("a SQL policy must not filter by time")
	}
	if strings.Count(sql, "(") != strings.Count(sql, ")") {
		t.Error("the brackets do not match")
	}
}

func TestLogNameIsTheOneOfTheSink(t *testing.T) {
	if VerdictLogID != sink.LoggingLogID {
		t.Errorf("rules read %s and the sink writes %s", VerdictLogID, sink.LoggingLogID)
	}
}
