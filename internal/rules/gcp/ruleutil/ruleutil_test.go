package ruleutil

import (
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/theHabesa1/syscadence/internal/rules"
)

func leafNames(e rules.Expr) (string, error) { return e.Field, nil }

var plain = Syntax{And: " and ", Or: " or ", Not: "not", Leaf: leafNames}

func f(name string) rules.Expr { return rules.Expr{Field: name, Op: rules.OpExists} }

func TestRenderParenthesises(t *testing.T) {
	not := rules.Expr{Any: []rules.Expr{f("c"), f("d")}}
	e := rules.Expr{All: []rules.Expr{f("a"), {Any: []rules.Expr{f("b"), {Not: &not}}}, {All: []rules.Expr{f("e")}}}}
	got, err := Render(e, plain)
	if err != nil {
		t.Fatal(err)
	}
	if want := "(a and (b or not(c or d)) and e)"; got != want {
		t.Errorf("got %s, want %s", got, want)
	}
}

func TestUnwrapKeepsSeparateGroups(t *testing.T) {
	for in, want := range map[string]string{
		"(a or b)":             "a or b",
		"(a or b) and (c)":     "(a or b) and (c)",
		`(a = "(" or b = ")")`: `(a = "(" or b = ")")`,
		"a":                    "a",
	} {
		if got := unwrap(in); got != want {
			t.Errorf("unwrap(%s) = %s, want %s", in, got, want)
		}
	}
}

func TestRenderRejectsMalformedTrees(t *testing.T) {
	deep := f("a")
	for range maxDepth + 2 {
		inner := deep
		deep = rules.Expr{Not: &inner}
	}
	both := f("a")
	both.Any = []rules.Expr{f("b")}
	for name, e := range map[string]rules.Expr{"empty": {}, "two kinds": both, "too deep": deep, "empty child": {All: []rules.Expr{{}, f("a")}}} {
		if _, err := Render(e, plain); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestOperands(t *testing.T) {
	ok := []struct {
		e    rules.Expr
		want []string
	}{
		{rules.Expr{Field: "x", Op: rules.OpEq, Value: "a"}, []string{"a"}},
		{rules.Expr{Field: "x", Op: rules.OpEq}, []string{""}},
		{rules.Expr{Field: "x", Op: rules.OpIn, Values: []string{"a", "b", "a"}}, []string{"a", "b"}},
		{rules.Expr{Field: "x", Op: rules.OpGTE, Value: "070"}, []string{"70"}},
		{rules.Expr{Field: "x", Op: rules.OpCIDR, Values: []string{"192.0.2.7/24", "2001:db8::1"}}, []string{"192.0.2.0/24", "2001:db8::1/128"}},
		{rules.Expr{Field: "x", Op: rules.OpExists}, nil},
	}
	for _, c := range ok {
		got, err := Operands(c.e)
		if err != nil || !reflect.DeepEqual(got, c.want) {
			t.Errorf("%+v: got %q, %v; want %q", c.e, got, err, c.want)
		}
	}
	bad := []rules.Expr{
		{Field: "x", Op: rules.OpContains},
		{Field: "x", Op: rules.OpContains, Value: "a\nb"},
		{Field: "x", Op: rules.OpContains, Value: "a\x00b"},
		{Field: "x", Op: rules.OpContains, Value: "\xff"},
		{Field: "x", Op: rules.OpRegex, Value: "(?=look)"},
		{Field: "x", Op: rules.OpRegex, Value: "("},
		{Field: "x", Op: rules.OpGTE, Value: "many"},
		{Field: "x", Op: rules.OpGTE, Value: "NaN"},
		{Field: "x", Op: rules.OpGTE, Values: []string{"1", "2"}},
		{Field: "x", Op: rules.OpCIDR, Value: "192.0.2.0/99"},
		{Field: "x", Op: "like", Value: "a"},
		{Field: "x", Op: rules.OpIn, Catalog: "tools.*"},
	}
	for _, e := range bad {
		if got, err := Operands(e); err == nil {
			t.Errorf("%+v: expected an error, got %q", e, got)
		}
	}
}

func TestStatusCodes(t *testing.T) {
	for _, c := range []struct {
		e    rules.Expr
		want []int
	}{
		{rules.Expr{Op: rules.OpEq, Value: "PERMISSION_DENIED"}, []int{7}},
		{rules.Expr{Op: rules.OpIn, Values: []string{"7", "unauthenticated"}}, []int{7, 16}},
		{rules.Expr{Op: rules.OpContains, Value: "denied"}, []int{7}},
		{rules.Expr{Op: rules.OpRegex, Value: "^(permission|unauth)"}, []int{7, 16}},
	} {
		got, err := StatusCodes(c.e)
		if err != nil || !reflect.DeepEqual(got, c.want) {
			t.Errorf("%+v: got %v, %v; want %v", c.e, got, err, c.want)
		}
	}
	all, err := StatusCodes(rules.Expr{Op: rules.OpExists})
	if err != nil || len(all) != 16 || all[0] != 1 {
		t.Errorf("exists: got %v, %v", all, err)
	}
	if _, err := StatusCodes(rules.Expr{Op: rules.OpEq, Value: "AccessDenied"}); !errors.Is(err, rules.ErrUnsupported) {
		t.Errorf("an AWS error code must not compile for Google Cloud, got %v", err)
	}
}

func TestPrepare(t *testing.T) {
	base := func() *rules.Rule {
		return &rules.Rule{Source: rules.SourceDNS, Match: rules.Expr{Field: "dns.query", Op: rules.OpExists}}
	}
	if q, err := Prepare(base(), "x"); err != nil || q != "" {
		t.Errorf("plain rule: %q, %v", q, err)
	}
	r := base()
	r.Native = map[string]string{"x": "  native text\n"}
	if q, err := Prepare(r, "x"); err != nil || q != "native text" {
		t.Errorf("native: %q, %v", q, err)
	}
	r = base()
	r.Exclude = map[string]string{"x": "no such log"}
	if _, err := Prepare(r, "x"); !errors.Is(err, rules.ErrUnsupported) || !strings.Contains(err.Error(), "no such log") {
		t.Errorf("exclude: %v", err)
	}
	r = &rules.Rule{Source: rules.SourceDNS, Native: map[string]string{"y": "q"}}
	if _, err := Prepare(r, "x"); !errors.Is(err, rules.ErrUnsupported) {
		t.Errorf("native for another backend only: %v", err)
	}
	r = base()
	r.Threshold = &rules.Threshold{GroupBy: []string{"cloud.action"}, Count: 2, Window: time.Minute}
	if _, err := Prepare(r, "x"); err == nil {
		t.Error("a group field of another source must fail")
	}
	r.Threshold = &rules.Threshold{GroupBy: []string{"source.ip"}, Window: time.Minute}
	if _, err := Prepare(r, "x"); err == nil {
		t.Error("a threshold without a count must fail")
	}
	if _, err := Prepare(nil, "x"); err == nil {
		t.Error("nil rule must fail")
	}
}

func TestSlugs(t *testing.T) {
	if got := Slug("  AI agent: 5+ tools / host "); got != "ai_agent_5_tools_host" {
		t.Errorf("got %q", got)
	}
	if _, err := Slugs([]*rules.Rule{{Name: "A b"}, {Name: "a-B"}}); err == nil {
		t.Error("colliding names must fail")
	}
}
