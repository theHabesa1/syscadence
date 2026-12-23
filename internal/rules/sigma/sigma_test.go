package sigma

import (
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/theHabesa1/syscadence/internal/rules"
)

func rule(s rules.Source, m rules.Expr) *rules.Rule {
	return &rules.Rule{
		ID: "3f0c7a52-6a0e-4c53-9d57-0f7a3b1f2c11", Name: "Example rule", Status: "experimental", Severity: "medium",
		Description: "An example\nover two lines.", Attack: []string{"T1059.004"}, Tactics: []string{"CredentialAccess"},
		Source: s, Match: m, FalsePositives: []string{"Authorised scans"}, References: []string{"https://example.com/a"},
	}
}

func leaf(field string, op rules.Op, values ...string) rules.Expr {
	e := rules.Expr{Field: field, Op: op}
	switch op {
	case rules.OpIn, rules.OpContainsAny, rules.OpCIDR:
		e.Values = values
	case rules.OpExists:
	default:
		e.Value = values[0]
	}
	return e
}

func all(es ...rules.Expr) rules.Expr   { return rules.Expr{All: es} }
func anyOf(es ...rules.Expr) rules.Expr { return rules.Expr{Any: es} }
func not(e rules.Expr) rules.Expr       { return rules.Expr{Not: &e} }

func TestSingleEventRule(t *testing.T) {
	r := rule(rules.SourceProcess, all(
		leaf("host.os", rules.OpEq, "linux"),
		leaf("process.name", rules.OpIn, "sh", "bash"),
		leaf("process.command_line", rules.OpContains, "a*b"),
		leaf("process.command_line", rules.OpContains, "c"),
		not(leaf("process.user", rules.OpEq, "root")),
	))
	got, err := New().Query(r)
	if err != nil {
		t.Fatal(err)
	}
	want := `title: Example rule
id: 3f0c7a52-6a0e-4c53-9d57-0f7a3b1f2c11
status: experimental
description: An example over two lines.
references:
    - https://example.com/a
author: Syscadence contributors
tags:
    - attack.credential-access
    - attack.t1059.004
logsource:
    category: process_creation
    product: linux
detection:
    selection:
        Image|endswith:
            - '/sh'
            - '/bash'
        CommandLine|contains: 'a\*b'
    selection_2:
        CommandLine|contains: 'c'
    filter:
        User: 'root'
    condition: selection and selection_2 and not filter
falsepositives:
    - Authorised scans
level: medium
`
	if got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
}

func TestCorrelation(t *testing.T) {
	r := rule(rules.SourceProcess, all(leaf("host.os", rules.OpEq, "linux"), leaf("process.name", rules.OpEq, "nmap")))
	r.Threshold = &rules.Threshold{GroupBy: []string{"host.name"}, Distinct: "process.name", Count: 5, Window: 10 * time.Minute}
	text, err := New().Query(r)
	if err != nil {
		t.Fatal(err)
	}
	docs, err := decodeAll(text)
	if err != nil || len(docs) != 2 {
		t.Fatalf("%d documents, %v", len(docs), err)
	}
	base, corr := docs[0], docs[1]
	if corr["id"] != r.ID || base["id"] == r.ID {
		t.Error("the alerting document must carry the rule id, and the base rule another one")
	}
	if !regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`).MatchString(base["id"].(string)) {
		t.Errorf("base id %v is not a version 5 UUID", base["id"])
	}
	if base["level"] != "informational" || corr["level"] != "medium" {
		t.Errorf("levels are %v and %v", base["level"], corr["level"])
	}
	if corr["detection"] != nil || corr["logsource"] != nil || base["correlation"] != nil {
		t.Error("a document mixes detection and correlation")
	}
	if !strings.Contains(text, `correlation:
    type: value_count
    rules:
        - example_rule_base
    group-by:
        - Computer
    timespan: 10m
    condition:
        gte: 5
        field: Image
`) || base["name"] != "example_rule_base" {
		t.Errorf("wrong correlation:\n%s", text)
	}

	r.Threshold.Distinct, r.Threshold.Window = "", 24*time.Hour
	if text, err = New().Query(r); err != nil || !strings.Contains(text, "type: event_count") ||
		!strings.Contains(text, "timespan: 1d") || strings.Contains(text, "field:") {
		t.Errorf("event count: %v\n%s", err, text)
	}
}

func TestTags(t *testing.T) {
	r := rule(rules.SourceAWS, leaf("cloud.action", rules.OpEq, "StopLogging"))
	r.Tactics = []string{"DefenseEvasion", "CommandAndControl"}
	r.Attack = []string{"T1685.002"}
	if got := strings.Join(tags(r), " "); got != "attack.defense-impairment attack.command-and-control attack.t1685.002" {
		t.Error(got)
	}
	r.Attack = []string{"T1070"}
	if got := tags(r)[0]; got != "attack.stealth" {
		t.Error(got)
	}
}

func TestUnsupported(t *testing.T) {
	same := rule(rules.SourceProcess, leaf("process.name", rules.OpEq, "nmap"))
	same.Threshold = &rules.Threshold{GroupBy: []string{"process.path"}, Distinct: "process.name", Count: 2, Window: time.Minute}
	for name, r := range map[string]*rules.Rule{
		"pattern on a name":     rule(rules.SourceProcess, leaf("process.name", rules.OpRegex, "^python")),
		"part of a name":        rule(rules.SourceProcess, leaf("process.name", rules.OpContains, "python")),
		"nested system":         rule(rules.SourceProcess, anyOf(leaf("host.os", rules.OpEq, "linux"), leaf("process.name", rules.OpEq, "x"))),
		"only the system":       rule(rules.SourceProcess, leaf("host.os", rules.OpEq, "linux")),
		"unknown system":        rule(rules.SourceProcess, all(leaf("host.os", rules.OpEq, "plan9"), leaf("process.name", rules.OpEq, "x"))),
		"count of a group key":  same,
		"unknown status number": rule(rules.SourceGCP, leaf("cloud.error_code", rules.OpEq, "NO_SUCH_CODE")),
	} {
		if _, err := New().Query(r); !errors.Is(err, rules.ErrUnsupported) {
			t.Errorf("%s: %v, want ErrUnsupported", name, err)
		}
	}
}

// TestSameMeaning evaluates generated rules on values that contain wildcards,
// backslashes and YAML syntax.
func TestSameMeaning(t *testing.T) {
	values := []string{
		`nmap`, `NMAP -sV`, `C:\tools\`, `\\host\share`, `a*b`, `aXb`, `\*`, `what?`, `whatX`, `it's`, `"q"`, `- a: b`,
		`#x`, `null`, `404`, `4.0`, `true`, `{{.}}`, `\`, `*`,
	}
	const f = "process.command_line"
	check := func(e rules.Expr) {
		t.Helper()
		r := rule(rules.SourceProcess, e)
		text, err := New().Query(r)
		if err != nil {
			t.Fatal(err)
		}
		docs, err := decodeAll(text)
		if err != nil {
			t.Fatal(err)
		}
		m, err := rules.NewMatcher(r)
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range values {
			for _, user := range []string{"root", "www"} {
				ev := map[string]string{f: v, "process.user": user, "process.name": "sh"}
				if got, want := evalDetection(docs[0]["detection"].(map[string]any), record(r.Source, ev)), m.Match(ev); got != want {
					t.Errorf("%q %s: %v, want %v\n%s", v, user, got, want, text)
				}
			}
		}
	}
	root := leaf("process.user", rules.OpEq, "root")
	for _, v := range values {
		for _, op := range []rules.Op{rules.OpEq, rules.OpContains, rules.OpStartsWith, rules.OpEndsWith} {
			x := leaf(f, op, v)
			check(x)
			check(anyOf(x, root))
			check(all(not(x), anyOf(root, not(all(x, root)))))
			check(not(anyOf(x, all(root, leaf("process.name", rules.OpEq, "sh")))))
		}
	}
	check(leaf(f, rules.OpContainsAny, "a*b", "404"))
	check(leaf(f, rules.OpRegex, `^\S+$`))
	check(all(leaf(f, rules.OpContains, "a"), leaf(f, rules.OpContains, "b"), leaf(f, rules.OpContains, "*")))
}

func TestNativeAndPaths(t *testing.T) {
	r := rule(rules.SourceDNS, rules.Expr{})
	r.Native = map[string]string{"sigma": "title: Native\n"}
	arts, _, err := rules.Compile([]*rules.Rule{r}, New())
	if err != nil {
		t.Fatal(err)
	}
	if len(arts) != 1 || arts[0].Path != "dns/example_rule.yml" || string(arts[0].Content) != "title: Native\n" {
		t.Errorf("%+v", arts)
	}
}
