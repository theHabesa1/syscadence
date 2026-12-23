package gcp

import (
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/theHabesa1/syscadence/internal/rules"
	"github.com/theHabesa1/syscadence/internal/rules/gcp/ruleutil"
)

// maxFilter is the longest Logging query, comments included.
// https://docs.cloud.google.com/logging/docs/view/logging-query-language
const maxFilter = 20000

// filterFor renders a rule without a threshold in the Logging query language.
// Comparisons there ignore case, except for regular expressions, and a
// comparison on a missing field is false while its NOT is true. That is what a
// rule means too.
func (s source) filterFor(match rules.Expr) (string, error) {
	ids := make([]string, len(s.logIDs))
	for i, id := range s.logIDs {
		ids[i] = "log_id(" + filterString(id) + ")"
	}
	parts := []string{ruleutil.Group(ids, " OR ")}
	for _, e := range ruleutil.TopLevel(match) {
		p, err := ruleutil.Render(e, ruleutil.Syntax{And: " AND ", Or: " OR ", Not: "NOT ", Leaf: s.filterLeaf})
		if err != nil {
			return "", err
		}
		parts = append(parts, p)
	}
	return checkFilter(strings.Join(parts, "\nAND "))
}

func checkFilter(f string) (string, error) {
	if n := utf8.RuneCountInString(f); n > maxFilter {
		return "", ruleutil.Unsupported("the filter has %d characters and Cloud Logging takes %d", n, maxFilter)
	}
	return f, nil
}

func filterString(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

// filterList writes one value, or ("a" OR "b") for several.
func filterList(vals []string) string {
	out := make([]string, len(vals))
	for i, v := range vals {
		out[i] = filterString(v)
	}
	return ruleutil.Group(out, " OR ")
}

func (s source) filterLeaf(e rules.Expr) (string, error) {
	f, ok := s.fields[e.Field]
	if !ok {
		return "", ruleutil.Unsupported("Cloud Logging has no field for %s", e.Field)
	}
	vals, err := ruleutil.Operands(e)
	if err != nil {
		return "", err
	}
	if e.Op == rules.OpExists {
		return f.filter + ":*", nil
	}
	switch f.kind {
	case kindInt:
		return numberLeaf(f.filter, e, vals)
	case kindStatus:
		codes, err := ruleutil.StatusCodes(e)
		if err != nil {
			return "", err
		}
		return f.filter + "=" + numbers(codes), nil
	}
	switch e.Op {
	case rules.OpEq, rules.OpIn:
		return f.filter + "=" + filterList(withPrefix(vals, f.prefix)), nil
	case rules.OpContains, rules.OpContainsAny:
		return f.filter + ":" + filterList(vals), nil
	case rules.OpStartsWith:
		return f.filter + "=~" + filterString("(?i)^"+plainPattern(withPrefix(vals, f.prefix))), nil
	case rules.OpEndsWith:
		return f.filter + "=~" + filterString("(?i)"+plainPattern(vals)+"$"), nil
	case rules.OpRegex:
		return f.filter + "=~" + filterString("(?i)"+vals[0]), nil
	case rules.OpCIDR:
		parts := make([]string, len(vals))
		for i, v := range vals {
			parts[i] = "ip_in_net(" + f.filter + ", " + filterString(v) + ")"
		}
		return ruleutil.Group(parts, " OR "), nil
	}
	return "", ruleutil.Unsupported("%s is text, and %s compares numbers", e.Field, e.Op)
}

// withPrefix adds the long form of values that are compared from the start.
func withPrefix(vals []string, prefix string) []string {
	if prefix == "" {
		return vals
	}
	out := make([]string, 0, 2*len(vals))
	for _, v := range vals {
		out = append(out, v, prefix+v)
	}
	return out
}

// plainPattern turns literal text into a pattern. Special characters are put in
// brackets, not behind a backslash: Google's reference does not say how many
// backslashes a pattern inside a quoted string needs, and brackets need none.
func plainPattern(vals []string) string {
	out := make([]string, len(vals))
	for i, v := range vals {
		var b strings.Builder
		for _, r := range v {
			switch {
			case r == '\\' || r == '^':
				b.WriteString(`\` + string(r))
			case strings.ContainsRune(`.+*?()|[]{}$`, r):
				b.WriteString("[" + string(r) + "]")
			default:
				b.WriteRune(r)
			}
		}
		out[i] = b.String()
	}
	if len(out) == 1 {
		return out[0]
	}
	return "(?:" + strings.Join(out, "|") + ")"
}

func numberLeaf(x string, e rules.Expr, vals []string) (string, error) {
	switch e.Op {
	case rules.OpGTE:
		return x + ">=" + vals[0], nil
	case rules.OpLTE:
		return x + "<=" + vals[0], nil
	case rules.OpEq, rules.OpIn:
		for _, v := range vals {
			if !whole(v) {
				return "", ruleutil.Unsupported("%s is a whole number and cannot equal %q", e.Field, v)
			}
		}
		return x + "=" + ruleutil.Group(vals, " OR "), nil
	}
	return "", ruleutil.Unsupported("%s is a number, and %s compares text", e.Field, e.Op)
}

func whole(s string) bool {
	return s != "" && len(s) < 10 && !strings.ContainsFunc(s, func(r rune) bool { return r < '0' || r > '9' })
}

func numbers(codes []int) string {
	out := make([]string, len(codes))
	for i, c := range codes {
		out[i] = fmt.Sprint(c)
	}
	return ruleutil.Group(out, " OR ")
}
