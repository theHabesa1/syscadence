// Package ruleutil holds the parts of rule compilation that do not depend on
// the target language: validation of operands, the walk over the expression
// tree, and the google.rpc.Code table that three backends need.
//
// It is shared by the sentinel, secops and gcp backends.
package ruleutil

import (
	"errors"
	"fmt"
	"math"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/theHabesa1/syscadence/internal/rules"
)

// maxDepth bounds the recursion over an expression tree.
const maxDepth = 32

// Unsupported returns an error that wraps rules.ErrUnsupported with a reason.
func Unsupported(format string, args ...any) error {
	return fmt.Errorf("%w: %s", rules.ErrUnsupported, fmt.Sprintf(format, args...))
}

// Prepare runs the checks that every backend shares. It returns the native
// query of the rule for this backend, or "" when the expression must be
// compiled.
func Prepare(r *rules.Rule, backend string) (string, error) {
	if r == nil {
		return "", errors.New("rule is nil")
	}
	if reason, ok := r.Exclude[backend]; ok {
		return "", Unsupported("the rule excludes %s: %s", backend, reason)
	}
	if native := strings.TrimSpace(r.Native[backend]); native != "" {
		return native, nil
	}
	if r.Match.IsZero() {
		return "", Unsupported("the rule has native queries only, and none for %s", backend)
	}
	if _, ok := rules.Fields[r.Source]; !ok {
		return "", fmt.Errorf("unknown source %q", r.Source)
	}
	if err := checkThreshold(r); err != nil {
		return "", err
	}
	return "", nil
}

func checkThreshold(r *rules.Rule) error {
	t := r.Threshold
	if t == nil {
		return nil
	}
	if t.Count < 1 || t.Window <= 0 {
		return fmt.Errorf("threshold needs a positive count and window, got %d in %s", t.Count, t.Window)
	}
	fields := t.GroupBy
	if t.Distinct != "" {
		fields = append(slices.Clone(fields), t.Distinct)
	}
	for _, f := range fields {
		if !KnownField(r.Source, f) {
			return fmt.Errorf("threshold: unknown field %q for source %s", f, r.Source)
		}
	}
	return nil
}

// KnownField reports whether a source has the canonical field.
func KnownField(s rules.Source, field string) bool {
	return slices.Contains(rules.Fields[s], field)
}

// Syntax renders the boolean structure of one target language.
type Syntax struct {
	And, Or string // the operator with its spaces, for example " and "
	Not     string // the prefix before a parenthesis, for example "not"
	Leaf    func(rules.Expr) (string, error)
}

// Render walks the tree. Every group of two or more parts gets parentheses, so
// the result never depends on operator precedence.
func Render(e rules.Expr, s Syntax) (string, error) { return render(e, s, 0) }

func render(e rules.Expr, s Syntax, depth int) (string, error) {
	if depth > maxDepth {
		return "", fmt.Errorf("expression is nested deeper than %d levels", maxDepth)
	}
	if err := oneOf(e); err != nil {
		return "", err
	}
	switch {
	case len(e.All) > 0:
		return join(e.All, s.And, s, depth)
	case len(e.Any) > 0:
		return join(e.Any, s.Or, s, depth)
	case e.Not != nil:
		inner, err := render(*e.Not, s, depth+1)
		if err != nil {
			return "", err
		}
		return s.Not + "(" + unwrap(inner) + ")", nil
	default:
		return s.Leaf(e)
	}
}

func join(parts []rules.Expr, op string, s Syntax, depth int) (string, error) {
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		text, err := render(p, s, depth+1)
		if err != nil {
			return "", err
		}
		out = append(out, text)
	}
	return Group(out, op), nil
}

// Group joins parts with an operator and adds parentheses when there are two or
// more of them.
func Group(parts []string, op string) string {
	if len(parts) == 1 {
		return parts[0]
	}
	return "(" + strings.Join(parts, op) + ")"
}

// unwrap removes one pair of parentheses that encloses the whole text. It gives
// up when quotes make the nesting hard to follow, which only costs a pair of
// redundant parentheses.
func unwrap(s string) string {
	if len(s) < 2 || s[0] != '(' || s[len(s)-1] != ')' || strings.ContainsAny(s, "\"'`/") {
		return s
	}
	level := 0
	for i := 0; i < len(s)-1; i++ {
		switch s[i] {
		case '(':
			level++
		case ')':
			level--
		}
		if level == 0 {
			return s
		}
	}
	return s[1 : len(s)-1]
}

// oneOf enforces the rule that exactly one of All, Any, Not and Field is set.
func oneOf(e rules.Expr) error {
	set := 0
	for _, b := range []bool{len(e.All) > 0, len(e.Any) > 0, e.Not != nil, e.Field != ""} {
		if b {
			set++
		}
	}
	if set != 1 {
		return fmt.Errorf("an expression needs exactly one of all, any, not and field, got %d", set)
	}
	return nil
}

// TopLevel splits a conjunction into its parts so that a backend can put each
// on its own line.
func TopLevel(e rules.Expr) []rules.Expr {
	if len(e.All) > 0 && len(e.Any) == 0 && e.Not == nil && e.Field == "" {
		return e.All
	}
	return []rules.Expr{e}
}

// Operands returns the checked operands of a leaf. A value never contains a
// control character, a regular expression always compiles, a number always
// parses and a network is always in canonical form, so backends only need to
// quote.
func Operands(e rules.Expr) ([]string, error) {
	if e.Op == rules.OpExists {
		return nil, nil
	}
	vals := e.Values
	if len(vals) == 0 {
		if e.Value == "" && e.Catalog != "" {
			return nil, fmt.Errorf("%s: catalog list %q was not expanded", e.Field, e.Catalog)
		}
		vals = []string{e.Value}
	}
	out := make([]string, 0, len(vals))
	for _, v := range vals {
		checked, err := operand(e.Op, v)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", e.Field, err)
		}
		if !slices.Contains(out, checked) {
			out = append(out, checked)
		}
	}
	if (e.Op == rules.OpGTE || e.Op == rules.OpLTE) && len(out) != 1 {
		return nil, fmt.Errorf("%s: %s needs one number", e.Field, e.Op)
	}
	return out, nil
}

func operand(op rules.Op, v string) (string, error) {
	if !utf8.ValidString(v) || strings.ContainsFunc(v, isControl) {
		return "", fmt.Errorf("value %q has control characters or invalid UTF-8", v)
	}
	if v == "" && op != rules.OpEq {
		return "", fmt.Errorf("%s needs a value", op)
	}
	switch op {
	case rules.OpEq, rules.OpIn, rules.OpContains, rules.OpContainsAny, rules.OpStartsWith, rules.OpEndsWith:
		return v, nil
	case rules.OpRegex:
		if _, err := regexp.Compile(v); err != nil {
			return "", err
		}
		return v, nil
	case rules.OpGTE, rules.OpLTE:
		return number(v)
	case rules.OpCIDR:
		return network(v)
	default:
		return "", fmt.Errorf("unknown operator %q", op)
	}
}

func isControl(r rune) bool { return r < 0x20 || r == 0x7f }

func number(v string) (string, error) {
	f, err := strconv.ParseFloat(v, 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) || f < 0 {
		return "", fmt.Errorf("%q is not a non-negative number", v)
	}
	return strconv.FormatFloat(f, 'f', -1, 64), nil
}

func network(v string) (string, error) {
	if addr, err := netip.ParseAddr(v); err == nil && addr.Zone() == "" {
		return netip.PrefixFrom(addr, addr.BitLen()).String(), nil
	}
	p, err := netip.ParsePrefix(v)
	if err != nil {
		return "", fmt.Errorf("%q is not a network", v)
	}
	return p.Masked().String(), nil
}

// SplitNetworks separates canonical networks by address family.
func SplitNetworks(cidrs []string) (v4, v6 []string) {
	for _, c := range cidrs {
		if strings.Contains(c, ":") {
			v6 = append(v6, c)
		} else {
			v4 = append(v4, c)
		}
	}
	return v4, v6
}

// statusNames is google.rpc.Code, indexed by number. Cloud Audit Logs store the
// number in protoPayload.status.code.
// https://github.com/googleapis/googleapis/blob/master/google/rpc/code.proto
var statusNames = []string{
	"OK", "CANCELLED", "UNKNOWN", "INVALID_ARGUMENT", "DEADLINE_EXCEEDED", "NOT_FOUND",
	"ALREADY_EXISTS", "PERMISSION_DENIED", "RESOURCE_EXHAUSTED", "FAILED_PRECONDITION", "ABORTED",
	"OUT_OF_RANGE", "UNIMPLEMENTED", "INTERNAL", "UNAVAILABLE", "DATA_LOSS", "UNAUTHENTICATED",
}

// StatusCodes returns the google.rpc.Code numbers for which a comparison on
// cloud.error_code is true. Rules may use names or numbers. The comparison is
// decided here because Google's logs hold the number only.
//
// A successful call has no status code, so 0 is never returned.
func StatusCodes(e rules.Expr) ([]int, error) {
	operands, err := Operands(e)
	if err != nil {
		return nil, err
	}
	var codes []int
	for code := 1; code < len(statusNames); code++ {
		if e.Op == rules.OpExists || Eval(e.Op, operands, statusNames[code]) || Eval(e.Op, operands, strconv.Itoa(code)) {
			codes = append(codes, code)
		}
	}
	if len(codes) == 0 {
		return nil, Unsupported("%s: %s %q matches no google.rpc.Code of a failed call", e.Field, e.Op, operands)
	}
	return codes, nil
}

// Eval applies a text comparison to one value, ignoring case. Any operand may
// match.
func Eval(op rules.Op, operands []string, s string) bool {
	lower := strings.ToLower(s)
	return slices.ContainsFunc(operands, func(o string) bool {
		v := strings.ToLower(o)
		switch op {
		case rules.OpEq, rules.OpIn:
			return lower == v
		case rules.OpContains, rules.OpContainsAny:
			return strings.Contains(lower, v)
		case rules.OpStartsWith:
			return strings.HasPrefix(lower, v)
		case rules.OpEndsWith:
			return strings.HasSuffix(lower, v)
		case rules.OpRegex:
			re, err := regexp.Compile("(?i)" + o)
			return err == nil && re.MatchString(s)
		default:
			return false
		}
	})
}

var notWord = regexp.MustCompile(`[^a-z0-9]+`)

// Slug turns a rule name into a lower-case identifier for file and resource
// names.
func Slug(name string) string {
	s := strings.Trim(notWord.ReplaceAllString(strings.ToLower(name), "_"), "_")
	if len(s) > 80 {
		s = strings.TrimRight(s[:80], "_")
	}
	if s == "" {
		return "rule"
	}
	return s
}

// Slugs names every rule and fails when two rules would share a name, because
// one file would then overwrite the other.
func Slugs(rs []*rules.Rule) ([]string, error) {
	seen := make(map[string]string, len(rs))
	out := make([]string, len(rs))
	for i, r := range rs {
		s := Slug(r.Name)
		if other, dup := seen[s]; dup {
			return nil, fmt.Errorf("rules %q and %q both compile to the name %q", other, r.Name, s)
		}
		seen[s] = r.Name
		out[i] = s
	}
	return out, nil
}
