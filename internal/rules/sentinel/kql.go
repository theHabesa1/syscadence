package sentinel

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/theHabesa1/syscadence/internal/rules"
	"github.com/theHabesa1/syscadence/internal/rules/gcp/ruleutil"
)

// quote writes a KQL string literal. Text with a backslash becomes a verbatim
// literal, which keeps paths and regular expressions readable.
// https://learn.microsoft.com/en-us/kusto/query/scalar-data-types/string
func quote(s string) string {
	if strings.Contains(s, `\`) {
		return `@"` + strings.ReplaceAll(s, `"`, `""`) + `"`
	}
	return `"` + strings.ReplaceAll(s, `"`, `\"`) + `"`
}

func quoteAll(vals []string) string {
	out := make([]string, len(vals))
	for i, v := range vals {
		out[i] = quote(v)
	}
	return strings.Join(out, ", ")
}

// where renders an expression as a KQL predicate.
func (t table) where(e rules.Expr) (string, error) {
	return ruleutil.Render(e, ruleutil.Syntax{And: " and ", Or: " or ", Not: "not", Leaf: t.leaf})
}

// leaf renders one comparison. Every result is true or false, never null: KQL
// drops a row when "not" is applied to null, while a rule means that a missing
// field does not match and its negation does.
func (t table) leaf(e rules.Expr) (string, error) {
	c, ok := t.fields[e.Field]
	if !ok {
		return "", ruleutil.Unsupported("%s has no column for %s", t.name, e.Field)
	}
	vals, err := ruleutil.Operands(e)
	if err != nil {
		return "", err
	}
	switch c.kind {
	case kindInt:
		return intLeaf(c, e, vals)
	case kindStatus:
		return statusLeaf(c, e)
	case kindOS:
		return osLeaf(e, vals)
	case kindProgram:
		return programLeaf(c, e.Op, vals)
	case kindIIS:
		return iisLeaf(c, e.Op, vals)
	case kindPath:
		return pathLeaf(c.expr, e.Op, vals)
	}
	return textLeaf(c.expr, e.Op, vals)
}

// longList is the number of substrings from which one regular expression is
// used instead of a chain of "contains". It saves about half of the characters.
const longList = 8

func textLeaf(x string, op rules.Op, vals []string) (string, error) {
	each := func(operator string) string {
		parts := make([]string, len(vals))
		for i, v := range vals {
			parts[i] = x + " " + operator + " " + quote(v)
		}
		return ruleutil.Group(parts, " or ")
	}
	switch op {
	case rules.OpExists:
		return "isnotempty(" + x + ")", nil
	case rules.OpEq, rules.OpIn:
		if len(vals) == 1 {
			return each("=~"), nil
		}
		return x + " in~ (" + quoteAll(vals) + ")", nil
	case rules.OpContains, rules.OpContainsAny:
		if len(vals) >= longList {
			return x + " matches regex " + quote("(?i)"+alternatives(vals)), nil
		}
		return each("contains"), nil
	case rules.OpStartsWith:
		return each("startswith"), nil
	case rules.OpEndsWith:
		return each("endswith"), nil
	case rules.OpRegex:
		if err := kustoRegex(vals[0]); err != nil {
			return "", err
		}
		return x + " matches regex " + quote("(?i)"+vals[0]), nil
	case rules.OpGTE:
		return fmt.Sprintf("coalesce(todouble(%s) >= %s, false)", x, vals[0]), nil
	case rules.OpLTE:
		return fmt.Sprintf("coalesce(todouble(%s) <= %s, false)", x, vals[0]), nil
	case rules.OpCIDR:
		return cidrLeaf(x, vals), nil
	}
	return "", ruleutil.Unsupported("operator %q on %s", op, x)
}

func alternatives(vals []string) string {
	out := make([]string, len(vals))
	for i, v := range vals {
		out[i] = regexp.QuoteMeta(v)
	}
	return "(?:" + strings.Join(out, "|") + ")"
}

func cidrLeaf(x string, nets []string) string {
	v4, v6 := ruleutil.SplitNetworks(nets)
	var parts []string
	if len(v4) > 0 {
		parts = append(parts, fmt.Sprintf("coalesce(ipv4_is_in_any_range(%s, %s), false)", x, quoteAll(v4)))
	}
	if len(v6) > 0 {
		parts = append(parts, fmt.Sprintf("coalesce(ipv6_is_in_any_range(%s, %s), false)", x, quoteAll(v6)))
	}
	return ruleutil.Group(parts, " or ")
}

func intLeaf(c column, e rules.Expr, vals []string) (string, error) {
	switch e.Op {
	case rules.OpExists:
		return "isnotnull(" + c.expr + ")", nil
	case rules.OpGTE:
		return c.expr + " >= " + vals[0], nil
	case rules.OpLTE:
		return c.expr + " <= " + vals[0], nil
	case rules.OpEq, rules.OpIn:
		for _, v := range vals {
			if !allDigits(v) {
				return "", ruleutil.Unsupported("%s is a whole number and cannot equal %q", e.Field, v)
			}
		}
		if len(vals) == 1 {
			return c.expr + " == " + vals[0], nil
		}
		return c.expr + " in (" + strings.Join(vals, ", ") + ")", nil
	}
	return "", ruleutil.Unsupported("%s is a number, and %s compares text", e.Field, e.Op)
}

func allDigits(s string) bool {
	return s != "" && len(s) < 10 && !strings.ContainsFunc(s, func(r rune) bool { return r < '0' || r > '9' })
}

// statusLeaf compares the status of a Google Cloud call. Zero means success.
func statusLeaf(c column, e rules.Expr) (string, error) {
	if e.Op == rules.OpExists {
		return c.expr + " != 0", nil
	}
	codes, err := ruleutil.StatusCodes(e)
	if err != nil {
		return "", err
	}
	list := make([]string, len(codes))
	for i, n := range codes {
		list[i] = fmt.Sprint(n)
	}
	return c.expr + " in (" + strings.Join(list, ", ") + ")", nil
}

// osLeaf tells Windows from other systems by the style of the path, because
// DeviceProcessEvents has no column for the operating system. A Mac has the
// same paths as Linux, so a Linux rule also sees Macs that Defender watches.
func osLeaf(e rules.Expr, vals []string) (string, error) {
	if e.Op != rules.OpEq && e.Op != rules.OpIn {
		return "", ruleutil.Unsupported("host.os supports eq and in only")
	}
	var parts []string
	for _, v := range vals {
		switch strings.ToLower(v) {
		case "linux":
			parts = append(parts, `FolderPath startswith "/"`)
		case "windows":
			parts = append(parts, `(isnotempty(FolderPath) and FolderPath !startswith "/")`)
		default:
			return "", ruleutil.Unsupported("DeviceProcessEvents has no column for the operating system %q", v)
		}
	}
	return ruleutil.Group(parts, " or "), nil
}

// bareName is a program name without the Windows suffix, as rules mean it.
func bareName(x string) string {
	return fmt.Sprintf(`replace_regex(%s, @"(?i)\.exe$", "")`, x)
}

// programLeaf compares program names. Equality lists both spellings, so that
// the filter runs on the stored column. Everything else drops the suffix first:
// a pattern such as "^nc$" would otherwise miss nc.exe.
func programLeaf(c column, op rules.Op, vals []string) (string, error) {
	if op != rules.OpEq && op != rules.OpIn {
		if op == rules.OpExists {
			return textLeaf(c.expr, op, vals)
		}
		return textLeaf(bareName(c.expr), op, vals)
	}
	names := make([]string, 0, 2*len(vals))
	for _, v := range vals {
		base := strings.TrimSuffix(strings.ToLower(v), ".exe")
		names = append(names, base)
		if !isScript(base) {
			names = append(names, base+".exe")
		}
	}
	return textLeaf(c.expr, rules.OpIn, names)
}

// isScript reports names that never get an ".exe" suffix.
func isScript(name string) bool {
	for _, ext := range []string{".sh", ".py", ".pl", ".rb"} {
		if strings.HasSuffix(name, ext) {
			return true
		}
	}
	return false
}

// iisLeaf compares a field in which IIS replaced spaces by plus signs. A real
// plus sign looks the same, so an operand with a space also matches a plus.
func iisLeaf(c column, op rules.Op, vals []string) (string, error) {
	if op == rules.OpRegex {
		plain, err := textLeaf(c.expr, op, vals)
		if err != nil {
			return "", err
		}
		spaced, err := textLeaf(fmt.Sprintf(`replace_string(%s, "+", " ")`, c.expr), op, vals)
		return ruleutil.Group([]string{plain, spaced}, " or "), err
	}
	encoded := make([]string, len(vals))
	for i, v := range vals {
		encoded[i] = strings.ReplaceAll(v, " ", "+")
	}
	return textLeaf(c.expr, op, encoded)
}

// requestTarget is the path with its query. IIS writes a dash when there is none.
const requestTarget = `strcat(csUriStem, iff(csUriQuery in ("", "-"), "", strcat("?", csUriQuery)))`

// pathLeaf compares the path of a request. Rules do not say whether the query
// belongs to it, and other web servers log both as one text. So whole paths,
// beginnings and endings are compared with the path alone, while a substring is
// looked for in both. A pattern may match either form, because it can be tied
// to the end of the path.
func pathLeaf(x string, op rules.Op, vals []string) (string, error) {
	switch op {
	case rules.OpContains, rules.OpContainsAny:
		return textLeaf(requestTarget, op, vals)
	case rules.OpRegex:
		alone, err := textLeaf(x, op, vals)
		if err != nil {
			return "", err
		}
		whole, err := textLeaf(requestTarget, op, vals)
		return ruleutil.Group([]string{alone, whole}, " or "), err
	}
	return textLeaf(x, op, vals)
}

// kustoRegex refuses patterns that mean something else in Kusto. Rules are
// checked as RE2; Kusto uses the Rust regex syntax, which adds set operations
// inside brackets, gives \< and \> a meaning, and does not know \Q or \C.
// https://learn.microsoft.com/en-us/kusto/query/regex
func kustoRegex(p string) error {
	inClass := false
	for i := 0; i < len(p); i++ {
		rest := p[i:]
		switch {
		case p[i] == '\\' && i+1 < len(p):
			if strings.ContainsRune("<>QEC", rune(p[i+1])) {
				return ruleutil.Unsupported("the regular expression uses %q, which Kusto reads differently", rest[:2])
			}
			i++
		case !inClass && p[i] == '[':
			inClass = true
			// A bracket right after the opening one is a literal member.
			if strings.HasPrefix(rest, "[^]") {
				i += 2
			} else if strings.HasPrefix(rest, "[]") || strings.HasPrefix(rest, "[^") {
				i++
			}
		case inClass && p[i] == ']':
			inClass = false
		case inClass && strings.HasPrefix(rest, "[:"):
			end := strings.Index(rest, ":]")
			if end < 0 {
				return ruleutil.Unsupported("the regular expression has a bracket inside a character class")
			}
			i += end + 1
		case inClass && (p[i] == '[' || strings.HasPrefix(rest, "&&") || strings.HasPrefix(rest, "--") || strings.HasPrefix(rest, "~~")):
			return ruleutil.Unsupported("the regular expression has %q inside a character class, which is a set operation in Kusto", rest[:1])
		}
	}
	return nil
}
