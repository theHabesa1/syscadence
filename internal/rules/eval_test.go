package rules

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func leaf(field string, op Op, value string, values ...string) Expr {
	return Expr{Field: field, Op: op, Value: value, Values: values}
}

func TestOperators(t *testing.T) {
	tests := []struct {
		expr Expr
		ev   map[string]string
		want bool
	}{
		{leaf("a", OpEq, "Bash"), map[string]string{"a": "bASH"}, true},
		{leaf("a", OpEq, "bash"), map[string]string{"a": "bash2"}, false},
		{leaf("a", OpIn, "", "x", "Y"), map[string]string{"a": "y"}, true},
		{leaf("a", OpIn, "", "x", "y"), map[string]string{"a": "xy"}, false},
		{leaf("a", OpContains, "SECRET"), map[string]string{"a": "my secrets"}, true},
		{leaf("a", OpContainsAny, "", "q", "cret"), map[string]string{"a": "SECRET"}, true},
		{leaf("a", OpContainsAny, "", "q", "z"), map[string]string{"a": "secret"}, false},
		{leaf("a", OpStartsWith, "get"), map[string]string{"a": "GetObject"}, true},
		{leaf("a", OpStartsWith, "object"), map[string]string{"a": "GetObject"}, false},
		{leaf("a", OpEndsWith, "OBJECT"), map[string]string{"a": "GetObject"}, true},
		{leaf("a", OpRegex, `ob.ect`), map[string]string{"a": "GetObject"}, true},
		{leaf("a", OpRegex, `^ob.ect`), map[string]string{"a": "GetObject"}, false},
		{leaf("a", OpGTE, "80"), map[string]string{"a": "80"}, true},
		{leaf("a", OpGTE, "80"), map[string]string{"a": "9"}, false}, // numeric, not text
		{leaf("a", OpGTE, "80"), map[string]string{"a": "many"}, false},
		{leaf("a", OpLTE, "80"), map[string]string{"a": "9"}, true},
		{leaf("a", OpCIDR, "", "192.0.2.0/24"), map[string]string{"a": "192.0.2.9"}, true},
		{leaf("a", OpCIDR, "", "192.0.2.0/24"), map[string]string{"a": "::ffff:192.0.2.9"}, true},
		{leaf("a", OpCIDR, "", "192.0.2.0/24"), map[string]string{"a": "198.51.100.1"}, false},
		{leaf("a", OpCIDR, "", "192.0.2.0/24"), map[string]string{"a": "not an address"}, false},
		{leaf("a", OpExists, ""), map[string]string{"a": "x"}, true},
		{leaf("a", OpExists, ""), map[string]string{"a": ""}, false},
		{leaf("a", OpEq, "x"), map[string]string{"b": "x"}, false},
		{Expr{Not: &Expr{Field: "a", Op: OpEq, Value: "x"}}, map[string]string{"b": "x"}, true},
		{Expr{All: []Expr{leaf("a", OpEq, "x"), leaf("b", OpEq, "y")}}, map[string]string{"a": "x"}, false},
		{Expr{Any: []Expr{leaf("a", OpEq, "x"), leaf("b", OpEq, "y")}}, map[string]string{"a": "x"}, true},
	}
	for i, tt := range tests {
		m, err := NewMatcher(&Rule{Match: tt.expr})
		if err != nil {
			t.Errorf("%d: %v", i, err)
			continue
		}
		if got := m.Match(tt.ev); got != tt.want {
			t.Errorf("%d: %+v on %v = %v, want %v", i, tt.expr, tt.ev, got, tt.want)
		}
	}
}

func TestThresholdWindows(t *testing.T) {
	at := func(sec int, host, tool string) map[string]string {
		return map[string]string{
			TimeKey:        time.Date(2026, 1, 1, 0, 0, sec, 0, time.UTC).Format(time.RFC3339),
			"host.name":    host,
			"process.name": tool,
		}
	}
	any := leaf("process.name", OpExists, "")
	count := &Threshold{GroupBy: []string{"host.name"}, Count: 3, Window: 10 * time.Second}
	distinct := &Threshold{GroupBy: []string{"host.name"}, Distinct: "process.name", Count: 3, Window: 10 * time.Second}
	tests := []struct {
		name   string
		th     *Threshold
		events []map[string]string
		want   bool
	}{
		{"exactly the window", count, []map[string]string{at(0, "a", "x"), at(5, "a", "x"), at(10, "a", "x")}, true},
		{"one second too long", count, []map[string]string{at(0, "a", "x"), at(5, "a", "x"), at(11, "a", "x")}, false},
		{"sliding, not fixed buckets", count, []map[string]string{at(0, "a", "x"), at(8, "a", "x"), at(12, "a", "x"), at(14, "a", "x")}, true},
		{"unsorted input", count, []map[string]string{at(14, "a", "x"), at(0, "a", "x"), at(12, "a", "x"), at(8, "a", "x")}, true},
		{"groups are separate", count, []map[string]string{at(0, "a", "x"), at(1, "b", "x"), at(2, "a", "x")}, false},
		{"repeats do not count as distinct", distinct, []map[string]string{at(0, "a", "x"), at(1, "a", "x"), at(2, "a", "x"), at(3, "a", "y")}, false},
		{"distinct reached", distinct, []map[string]string{at(0, "a", "x"), at(1, "a", "y"), at(2, "a", "z")}, true},
		{"a distinct value leaves the window", distinct, []map[string]string{at(0, "a", "x"), at(9, "a", "y"), at(11, "a", "z")}, false},
	}
	for _, tt := range tests {
		m, err := NewMatcher(&Rule{Match: any, Threshold: tt.th})
		if err != nil {
			t.Fatal(err)
		}
		got, err := m.Detect(tt.events)
		if err != nil || got != tt.want {
			t.Errorf("%s: got %v, %v; want %v", tt.name, got, err, tt.want)
		}
	}
}

func TestDetectTimeProblems(t *testing.T) {
	m, err := NewMatcher(&Rule{
		Match:     leaf("process.name", OpExists, ""),
		Threshold: &Threshold{GroupBy: []string{"host.name"}, Count: 2, Window: time.Minute},
	})
	if err != nil {
		t.Fatal(err)
	}
	ev := func(ts string) map[string]string {
		e := map[string]string{"host.name": "a", "process.name": "x"}
		if ts != "" {
			e[TimeKey] = ts
		}
		return e
	}
	if _, err := m.Detect([]map[string]string{ev("yesterday")}); err == nil {
		t.Error("bad time was accepted")
	}
	if _, err := m.Detect([]map[string]string{ev("2026-01-01T00:00:00Z"), ev("")}); err == nil {
		t.Error("mixed times were accepted")
	}
	if got, err := m.Detect([]map[string]string{ev(""), ev("")}); err != nil || !got {
		t.Errorf("events without time: %v, %v", got, err)
	}
	// An event without the group key belongs to nobody.
	if got, _ := m.Detect([]map[string]string{{"process.name": "x"}, {"process.name": "x"}}); got {
		t.Error("events without a group key were counted together")
	}
}

func TestGroupKeyIsUnambiguous(t *testing.T) {
	a, _ := groupKey(map[string]string{"x": "1:a", "y": "b"}, []string{"x", "y"})
	b, _ := groupKey(map[string]string{"x": "1", "y": "a1:b"}, []string{"x", "y"})
	if a == b {
		t.Errorf("different groups share the key %q", a)
	}
}

func TestRunTestsReportsWrongAnswers(t *testing.T) {
	r := &Rule{Name: "r", Path: "p.yaml", Match: leaf("process.name", OpEq, "nmap"), Tests: []Test{
		{Name: "should hit", Match: true, Events: []map[string]string{{"process.name": "ls"}}},
		{Name: "fine", Match: false, Events: []map[string]string{{"process.name": "ls"}}},
	}}
	err := r.RunTests()
	if err == nil || !strings.Contains(err.Error(), "should hit") || strings.Contains(err.Error(), "fine") {
		t.Errorf("got %v", err)
	}
}

func TestMatcherDepth(t *testing.T) {
	e := leaf("a", OpExists, "")
	for range maxDepth + 2 {
		inner := e
		e = Expr{Not: &inner}
	}
	if _, err := NewMatcher(&Rule{Match: e}); err == nil {
		t.Error("unbounded nesting was accepted")
	}
}

func ExampleMatcher_Detect() {
	m, _ := NewMatcher(&Rule{Match: Expr{Field: "process.name", Op: OpEq, Value: "nmap"}})
	fired, _ := m.Detect([]map[string]string{{"process.name": "NMAP"}})
	fmt.Println(fired)
	// Output: true
}
