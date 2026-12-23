package rules

import (
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/theHabesa1/syscadence/internal/catalog"
)

const validRule = `id: 3f0c7a52-6a0e-4c53-9d57-0f7a3b1f2c11
name: Example rule
status: experimental
description: One host starts many tools.
severity: medium
attack: [T1046]
tactics: [Discovery]
source: process
match:
  all:
    - {field: host.os, op: eq, value: linux}
    - {field: process.name, op: in, catalog: tools.discovery}
threshold:
  group_by: [host.name]
  distinct: process.name
  count: 2
  window: 10m
false_positives: [Authorised scans]
references: ['https://example.com/a']
tests:
  - name: two tools
    match: true
    events:
      - {host.os: linux, host.name: web-01, process.name: nmap}
      - {host.os: linux, host.name: web-01, process.name: masscan}
  - name: one tool twice
    match: false
    events:
      - {host.os: linux, host.name: web-01, process.name: nmap}
      - {host.os: linux, host.name: web-01, process.name: nmap}
`

func edit(t *testing.T, old, new string) string {
	t.Helper()
	if !strings.Contains(validRule, old) {
		t.Fatalf("test is out of date: %q is not in the base rule", old)
	}
	return strings.Replace(validRule, old, new, 1)
}

func TestLoadExpandsAndParses(t *testing.T) {
	rs, err := Load(fstest.MapFS{
		"process/a.yaml": {Data: []byte(validRule)},
		"README.md":      {Data: []byte("not a rule")},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) != 1 {
		t.Fatalf("got %d rules, want 1", len(rs))
	}
	r := rs[0]
	if r.Path != "process/a.yaml" {
		t.Errorf("path = %q", r.Path)
	}
	if r.Threshold.Window != 10*time.Minute {
		t.Errorf("window = %v", r.Threshold.Window)
	}
	got := r.Match.All[1].Values
	if len(got) != len(catalog.Default().Tools["discovery"]) {
		t.Errorf("catalog expanded to %d values: %v", len(got), got)
	}
	if err := r.RunTests(); err != nil {
		t.Error(err)
	}
}

func TestLoadDoesNotAliasCatalog(t *testing.T) {
	list, err := catalogList(catalog.Default(), "shells")
	if err != nil {
		t.Fatal(err)
	}
	list[0] = "changed"
	if catalog.Default().Shells[0] == "changed" {
		t.Fatal("a rule can modify the shared catalog")
	}
}

func TestCatalogLists(t *testing.T) {
	for _, name := range []string{"tools.*", "tools.credential", "shells", "services", "llm_domains", "coding_agents", "dual_use"} {
		if list, err := catalogList(catalog.Default(), name); err != nil || len(list) == 0 {
			t.Errorf("%s: %d values, error %v", name, len(list), err)
		}
	}
	for _, name := range []string{"tools", "tools.", "tools.none", "secrets", ""} {
		if _, err := catalogList(catalog.Default(), name); err == nil {
			t.Errorf("%q was accepted", name)
		}
	}
}

func TestParseRejects(t *testing.T) {
	tests := []struct {
		name, yaml, want string
	}{
		{"unknown key", edit(t, "status:", "colour: red\nstatus:"), "colour"},
		{"unknown key in match", edit(t, "{field: host.os,", "{fields: host.os,"), "fields"},
		{"bad id", edit(t, "3f0c7a52-6a0e", "3F0C7A52-6a0e"), "UUID"},
		{"bad status", edit(t, "experimental", "beta"), "status"},
		{"bad severity", edit(t, "severity: medium", "severity: urgent"), "severity"},
		{"bad technique", edit(t, "[T1046]", "[T104]"), "T104"},
		{"no technique", edit(t, "[T1046]", "[]"), "attack"},
		{"bad tactic", edit(t, "[Discovery]", "[Credential Access]"), "tactics"},
		{"unknown source", edit(t, "source: process", "source: netflow"), "source"},
		{"field of another source", edit(t, "field: host.os", "field: cloud.action"), "cloud.action"},
		{"unknown op", edit(t, "op: eq", "op: equals"), "equals"},
		{"missing op", edit(t, "op: eq, ", ""), "unknown op"},
		{"value for a list op", edit(t, "op: in, catalog: tools.discovery", "op: in, value: nmap"), "op in"},
		{"values for a single op", edit(t, "op: eq, value: linux", "op: eq, values: [linux]"), "op eq"},
		{"unknown catalog", edit(t, "tools.discovery", "tools.kitchen"), "tools.kitchen"},
		{"two node kinds", edit(t, "{field: host.os, op: eq, value: linux}", "{field: host.os, op: eq, value: linux, not: {field: host.os, op: exists}}"), "exactly one"},
		{"empty node", edit(t, "{field: host.os, op: eq, value: linux}", "{}"), "exactly one"},
		{"operand without field", edit(t, "{field: host.os, op: eq, value: linux}", "{value: linux, not: {field: host.os, op: exists}}"), "need a field"},
		{"bad regex", edit(t, "op: eq, value: linux", "op: regex, value: '(a'"), "missing closing"},
		{"look-around is not RE2", edit(t, "op: eq, value: linux", "op: regex, value: '(?=a)'"), "invalid"},
		{"number needed", edit(t, "op: eq, value: linux", "op: gte, value: many"), "number"},
		{"bad cidr", edit(t, "op: eq, value: linux", "op: cidr, values: [10.0.0.0]"), "cidr"},
		{"value with exists", edit(t, "op: eq, value: linux", "op: exists, value: x"), "exists"},
		{"no group", edit(t, "  group_by: [host.name]\n", ""), "group_by"},
		{"group field unknown", edit(t, "group_by: [host.name]", "group_by: [host.nam]"), "host.nam"},
		{"count missing", edit(t, "  count: 2\n", ""), "count"},
		{"window missing", edit(t, "  window: 10m\n", ""), "window"},
		{"window below a second", edit(t, "window: 10m", "window: 10ms"), "window"},
		{"window without a unit", edit(t, "window: 10m", "window: ten"), "ten"},
		{"distinct equals group", edit(t, "distinct: process.name", "distinct: host.name"), "distinct"},
		{"no false positives", edit(t, "[Authorised scans]", "[]"), "false_positives"},
		{"no references", edit(t, "['https://example.com/a']", "[]"), "references"},
		{"reference is not a URL", edit(t, "https://example.com/a", "see the wiki"), "https"},
		{"only negative tests", edit(t, "match: true", "match: false"), "at least one"},
		{"only positive tests", edit(t, "match: false", "match: true"), "at least one"},
		{"test field unknown", edit(t, "process.name: masscan", "process.nam: masscan"), "process.nam"},
		{"native for unknown target", edit(t, "tests:", "native: {splunk: 'x'}\ntests:"), "splunk"},
		{"exclude without reason", edit(t, "tests:", "exclude: {sigma: ''}\ntests:"), "reason"},
		{"two documents", validRule + "---\n" + validRule, "one rule per file"},
		{"empty file", "", "empty"},
		{"not a mapping", "- a\n- b\n", "cannot unmarshal"},
		{"self reference", "match: &a {not: *a}\n", "contains itself"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r, err := Parse([]byte(tt.yaml))
			if err == nil {
				t.Fatalf("accepted: %+v", r)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error %q does not mention %q", err, tt.want)
			}
		})
	}
}

func TestParseBounds(t *testing.T) {
	deep := "match: " + strings.Repeat("{not: ", 40) + "{field: host.os, op: exists}" + strings.Repeat("}", 40)
	if _, err := Parse([]byte(deep)); err == nil || !strings.Contains(err.Error(), "deeper") {
		t.Errorf("deep nesting: %v", err)
	}
	if _, err := Parse(make([]byte, maxFileBytes+1)); err == nil {
		t.Error("oversized file was accepted")
	}
	if _, err := Load(fstest.MapFS{"big.yaml": {Data: make([]byte, maxFileBytes+100)}}); err == nil {
		t.Error("oversized file was loaded")
	}
}

func TestLoadReportsAllProblemsAndDuplicates(t *testing.T) {
	_, err := Load(fstest.MapFS{
		"a.yaml": {Data: []byte(validRule)},
		"b.yaml": {Data: []byte(validRule)},
		"c.yaml": {Data: []byte(edit(t, "severity: medium", "severity: urgent"))},
	})
	if err == nil {
		t.Fatal("no error")
	}
	for _, want := range []string{"id 3f0c7a52", `name "Example rule"`, "c.yaml", "urgent"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error does not mention %q: %v", want, err)
		}
	}
}

func TestNativeOnlyRule(t *testing.T) {
	base := validRule[:strings.Index(validRule, "match:")]
	tail := "native: {sigma: 'title: x'}\nfalse_positives: [a]\nreferences: ['https://example.com/']\n"
	r, err := Parse([]byte(base + tail))
	if err != nil {
		t.Fatal(err)
	}
	if err := r.RunTests(); err != nil {
		t.Error(err)
	}
	// Tests on such a rule could never run, so they are refused.
	if _, err := Parse([]byte(base + tail + validRule[strings.Index(validRule, "tests:"):])); err == nil {
		t.Error("tests on a native-only rule were accepted")
	}
}

func FuzzParse(f *testing.F) {
	f.Add([]byte(validRule))
	f.Add([]byte("match: &a [*a]"))
	f.Add([]byte("id: !!binary x\nmatch: {all: [null]}"))
	f.Fuzz(func(t *testing.T, data []byte) {
		r, err := Parse(data)
		if err != nil {
			return
		}
		// An accepted rule must be usable.
		if r.Match.IsZero() {
			return
		}
		m, err := NewMatcher(r)
		if err != nil {
			t.Fatalf("validated rule does not compile: %v", err)
		}
		m.Match(map[string]string{"process.name": "x"})
	})
}
