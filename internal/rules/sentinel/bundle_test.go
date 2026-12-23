package sentinel

import (
	"bytes"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/theHabesa1/syscadence/internal/rules"
)

func sampleBundle(t *testing.T) []rules.Artifact {
	t.Helper()
	s := samples()
	arts, err := New().Bundle([]*rules.Rule{s["verdict"], s["process"], s["aws_distinct"], s["gcp_count"]})
	if err != nil {
		t.Fatal(err)
	}
	return arts
}

func TestBundleGolden(t *testing.T) {
	for _, a := range sampleBundle(t) {
		switch a.Path {
		case TemplateFile:
			golden(t, "template.json", a.Content)
		case "analytic-rules/permission_probing.yaml":
			golden(t, "permission_probing.yaml", a.Content)
		}
	}
}

func TestTemplateHasRequiredProperties(t *testing.T) {
	arts := sampleBundle(t)
	var doc struct {
		Parameters map[string]map[string]any
		Resources  []struct {
			Type, APIVersion, Name, Condition, Scope, Kind string
			Properties                                     map[string]any
		}
	}
	if err := json.Unmarshal(arts[0].Content, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Parameters["enabled"]["defaultValue"] != false {
		t.Error("rules must arrive disabled")
	}
	if len(doc.Resources) != 4 {
		t.Fatalf("got %d resources, want 4", len(doc.Resources))
	}
	span := regexp.MustCompile(`^P(T\d+[MH]|\d+D)$`)
	technique := regexp.MustCompile(`^T\d{4}$`)
	for _, r := range doc.Resources {
		if r.Type != "Microsoft.SecurityInsights/alertRules" || r.APIVersion != "2025-09-01" || r.Kind != "Scheduled" {
			t.Errorf("wrong resource type: %+v", r)
		}
		if !strings.HasPrefix(r.Name, "[guid(") || r.Scope == "" || r.Condition == "" {
			t.Errorf("name, scope or condition: %q %q %q", r.Name, r.Scope, r.Condition)
		}
		for _, key := range []string{"displayName", "enabled", "severity", "query", "queryFrequency", "queryPeriod",
			"triggerOperator", "triggerThreshold", "suppressionEnabled", "suppressionDuration", "tactics", "techniques", "entityMappings"} {
			if _, ok := r.Properties[key]; !ok {
				t.Errorf("%v: %s is missing", r.Properties["displayName"], key)
			}
		}
		if r.Properties["enabled"] != "[parameters('enabled')]" {
			t.Errorf("enabled = %v", r.Properties["enabled"])
		}
		for _, key := range []string{"queryFrequency", "queryPeriod", "suppressionDuration"} {
			if s := r.Properties[key].(string); !span.MatchString(s) {
				t.Errorf("%s = %q is not an ISO 8601 duration", key, s)
			}
		}
		for _, x := range r.Properties["techniques"].([]any) {
			if !technique.MatchString(x.(string)) {
				t.Errorf("technique %v is not a parent", x)
			}
		}
		if n := len(r.Properties["customDetails"].(map[string]any)); n > 20 {
			t.Errorf("%d custom details, Sentinel takes 20", n)
		}
	}
}

// Every column in a mapping or detail has to exist in the query result, or the
// deployment is refused.
func TestMappedColumnsAreInTheQuery(t *testing.T) {
	s := samples()
	for _, name := range []string{"aws_distinct", "gcp_count"} {
		p, err := pack(s[name])
		if err != nil {
			t.Fatal(err)
		}
		report := p.query.text[strings.Index(p.query.text, "\nHits\n"):]
		for _, e := range p.entities {
			for _, f := range e.FieldMappings {
				if !strings.Contains(report, f.ColumnName) {
					t.Errorf("%s: entity column %s is not in the result", name, f.ColumnName)
				}
			}
		}
		for _, col := range p.details {
			if !strings.Contains(report, col) {
				t.Errorf("%s: detail column %s is not in the result", name, col)
			}
		}
	}
	// Verdict columns come straight from the table.
	var known []string
	for _, c := range Columns() {
		known = append(known, c.Name)
	}
	v := tables[rules.SourceVerdict]
	for _, d := range v.details {
		if !slices.Contains(known, d[1]) {
			t.Errorf("detail column %s is not in the verdict table", d[1])
		}
	}
	for _, e := range v.entities {
		for _, f := range e.fields {
			if !slices.Contains(known, f[1]) {
				t.Errorf("entity column %s is not in the verdict table", f[1])
			}
		}
	}
	for field, c := range v.fields {
		if !slices.Contains(known, c.expr) {
			t.Errorf("%s maps to %s, which is not in the verdict table", field, c.expr)
		}
	}
}

func TestEveryCanonicalFieldIsMapped(t *testing.T) {
	for src, fields := range rules.Fields {
		for _, f := range fields {
			if _, ok := tables[src].fields[f]; !ok {
				t.Errorf("%s: %s has no mapping", src, f)
			}
		}
	}
}

func TestYAMLKeepsTheQueryAndSubTechniques(t *testing.T) {
	arts := sampleBundle(t)
	i := slices.IndexFunc(arts, func(a rules.Artifact) bool { return a.Path == "analytic-rules/permission_probing.yaml" })
	if i < 0 {
		t.Fatal("file is missing")
	}
	var doc yamlRule
	dec := yaml.NewDecoder(bytes.NewReader(arts[i].Content))
	dec.KnownFields(true)
	if err := dec.Decode(&doc); err != nil {
		t.Fatal(err)
	}
	want, err := New().Query(samples()["aws_distinct"])
	if err != nil {
		t.Fatal(err)
	}
	if doc.Query != want {
		t.Error("the YAML holds a different query")
	}
	if !slices.Contains(doc.Techniques, "T1059.004") {
		t.Errorf("techniques = %v", doc.Techniques)
	}
}

func TestLiteralEscapesArmExpressions(t *testing.T) {
	for in, want := range map[string]string{"[x]": "[[x]", "[x] y": "[x] y", "x": "x"} {
		if got := literal(in); got != want {
			t.Errorf("literal(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestBundleRejectsNameClash(t *testing.T) {
	a := rule("Same name", rules.SourceVerdict, leaf("verdict.class", rules.OpExists))
	b := rule("same-name", rules.SourceVerdict, leaf("verdict.class", rules.OpExists))
	if _, err := New().Bundle([]*rules.Rule{a, b}); err == nil {
		t.Error("two rules with one file name were accepted")
	}
}
