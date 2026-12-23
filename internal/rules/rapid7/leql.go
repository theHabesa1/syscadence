package rapid7

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/theHabesa1/syscadence/internal/rules"
	"github.com/theHabesa1/syscadence/internal/rules/gcp/ruleutil"
)

// maxDepth bounds the recursion over an expression. The loader allows less.
const maxDepth = 32

func unsupported(format string, args ...any) error {
	return fmt.Errorf("%s: %w", fmt.Sprintf(format, args...), rules.ErrUnsupported)
}

// emitter renders one expression. os is the operating system the rule is fixed
// to, or "".
type emitter struct {
	fields map[string]field
	os     string
}

// conjuncts renders the parts of the outermost AND, so that callers can choose
// between one line and one part per line.
func (e emitter) conjuncts(x rules.Expr) ([]string, error) {
	parts := x.All
	if len(parts) == 0 {
		parts = []rules.Expr{x}
	}
	out := make([]string, len(parts))
	for i, p := range parts {
		s, err := e.expr(p, false, 1)
		if err != nil {
			return nil, err
		}
		out[i] = s
	}
	return out, nil
}

// expr renders a node. LEQL documents NOT in front of list and text operators
// but not in front of a parenthesis, so a negation is carried down to the
// comparisons (De Morgan).
func (e emitter) expr(x rules.Expr, neg bool, depth int) (string, error) {
	if depth > maxDepth {
		return "", errors.New("expression is too deep")
	}
	switch {
	case len(x.All) > 0:
		return e.group(x.All, neg, map[bool]string{false: " AND ", true: " OR "}[neg], depth)
	case len(x.Any) > 0:
		return e.group(x.Any, neg, map[bool]string{false: " OR ", true: " AND "}[neg], depth)
	case x.Not != nil:
		return e.expr(*x.Not, !neg, depth+1)
	default:
		return e.leaf(x, neg)
	}
}

// group always adds parentheses: AND binds stronger than OR in LEQL, and a
// reader should not have to know that.
func (e emitter) group(parts []rules.Expr, neg bool, op string, depth int) (string, error) {
	out := make([]string, len(parts))
	for i, p := range parts {
		s, err := e.expr(p, neg, depth+1)
		if err != nil {
			return "", err
		}
		out[i] = s
	}
	if len(out) == 1 {
		return out[0], nil
	}
	return "(" + strings.Join(out, op) + ")", nil
}

func (e emitter) leaf(x rules.Expr, neg bool) (string, error) {
	f, ok := e.fields[x.Field]
	if !ok {
		return "", unsupported("there is no Rapid7 key for %s", x.Field)
	}
	if x.Op == rules.OpExists && neg {
		// "NOT" with a list might be false for a missing key as well, and then
		// the rule would never fire. A refusal is better than silence.
		return "", unsupported("LEQL does not document a test for a missing key (%s)", x.Field)
	}
	switch f.kind {
	case statusCode:
		return statusLeaf(f.key, x, neg)
	case number:
		return numberLeaf(f.key, x, neg)
	}
	values := x.Values
	if len(values) == 0 && x.Value != "" {
		values = []string{x.Value}
	}
	for _, v := range values {
		if strings.ContainsFunc(v, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
			return "", fmt.Errorf("%s: value has a control character", x.Field)
		}
	}
	not := map[bool]string{true: "NOT "}[neg]
	switch x.Op {
	case rules.OpExists:
		return f.key + " = /.+/", nil
	case rules.OpEq, rules.OpIn:
		if f.kind == name {
			values = e.nameValues(values)
		}
		return textLeaf(f.key, not, "IIN", values, "^", "$")
	case rules.OpContains, rules.OpContainsAny:
		return textLeaf(f.key, not, "ICONTAINS", values, "", "")
	case rules.OpStartsWith:
		return textLeaf(f.key, not, "ISTARTS-WITH", values, "^", "")
	case rules.OpEndsWith: // LEQL has no such operator
		end := "$"
		if f.kind == name && e.os != "linux" {
			end = `(?:\.exe)?$`
		}
		return regexLeaf(f.key, neg, regexp.QuoteMeta(x.Value)+end)
	case rules.OpRegex:
		p := x.Value
		if f.kind == name && e.os != "linux" {
			var err error
			if p, err = nameRegex(p); err != nil {
				return "", err
			}
		}
		return regexLeaf(f.key, neg, p)
	case rules.OpCIDR:
		return cidrLeaf(f.key, not, values)
	case rules.OpGTE, rules.OpLTE:
		return "", unsupported("%s is text in Rapid7, so it has no numeric order", f.key)
	default:
		return "", fmt.Errorf("unknown operator %q", x.Op)
	}
}

// textLeaf renders a comparison with one or more literal values. Values that
// have no safe quoted form turn the comparison into a regular expression with
// the same meaning, which before and after anchor.
func textLeaf(key, not, op string, values []string, before, after string) (string, error) {
	quoted := make([]string, len(values))
	for i, v := range values {
		q, ok := quote(v)
		if !ok {
			alternatives := make([]string, len(values))
			for i, v := range values {
				alternatives[i] = regexp.QuoteMeta(v)
			}
			p := before + "(?:" + strings.Join(alternatives, "|") + ")" + after
			return regexLeaf(key, not != "", p)
		}
		quoted[i] = q
	}
	if op != "IIN" && len(quoted) == 1 {
		return key + " " + not + op + " " + quoted[0], nil
	}
	if op != "IIN" {
		op += "-ANY"
	}
	return key + " " + not + op + " [" + strings.Join(quoted, ", ") + "]", nil
}

// quote chooses quotation marks as the LEQL reference describes: double quotes,
// single quotes when the value has double ones, triple quotes when it has both.
// A backslash inside quotes stands for itself. It reports false when the result
// could be misread: a quotation mark or backslash next to the closing quote, a
// backslash before a quotation mark, or "${", which starts a LEQL variable.
func quote(v string) (string, bool) {
	if strings.Contains(v, "${") || strings.Contains(v, `\"`) || strings.Contains(v, `\'`) || strings.HasSuffix(v, `\`) {
		return "", false
	}
	switch hasDouble, hasSingle := strings.Contains(v, `"`), strings.Contains(v, "'"); {
	case !hasDouble:
		return `"` + v + `"`, true
	case !hasSingle:
		return "'" + v + "'", true
	case strings.Contains(v, "'''") || strings.HasPrefix(v, "'") || strings.HasSuffix(v, "'"):
		return "", false
	default:
		return "'''" + v + "'''", true
	}
}

func regexLeaf(key string, neg bool, pattern string) (string, error) {
	lit, err := regexLiteral(pattern)
	if err != nil {
		return "", fmt.Errorf("%s: %w", key, err)
	}
	if neg {
		return key + " NOT IN [" + lit + "]", nil
	}
	return key + " = " + lit, nil
}

// regexLiteral writes a pattern as /.../i. LEQL uses RE2, like Go.
//
// The reference says that a regular expression matches a part of the value by
// default, but the published examples for one key put ".*" around the pattern.
// We do the same, so the result is right under either reading.
func regexLiteral(p string) (string, error) {
	if _, err := regexp.Compile("(?i)" + p); err != nil {
		return "", err
	}
	if strings.Contains(p, `\Q`) || strings.ContainsAny(p, "\r\n") {
		return "", errors.New(`regular expression uses \Q or a line break, which cannot be written safely`)
	}
	switch start, end := strings.HasPrefix(p, "^"), endsWithAnchor(p); {
	case hasTopLevelBar(p):
		p = ".*(?:" + p + ").*"
	case !start && !end:
		p = ".*" + p + ".*"
	case !start:
		p = ".*" + p
	case !end:
		p += ".*"
	}
	var b strings.Builder
	b.WriteByte('/')
	for i := 0; i < len(p); i++ {
		switch {
		case p[i] == '\\' && i+1 < len(p):
			b.WriteString(p[i : i+2])
			i++
		case p[i] == '/':
			b.WriteString(`\/`)
		default:
			b.WriteByte(p[i])
		}
	}
	b.WriteString("/i")
	return b.String(), nil
}

// endsWithAnchor reports whether the last character is "$" and not "\$".
func endsWithAnchor(p string) bool {
	if !strings.HasSuffix(p, "$") {
		return false
	}
	before := strings.TrimSuffix(p, "$")
	backslashes := len(before) - len(strings.TrimRight(before, `\`))
	return backslashes%2 == 0
}

// hasTopLevelBar reports whether the pattern is an alternation that is not
// inside parentheses. Anchors then belong to one branch only.
func hasTopLevelBar(p string) bool {
	depth, class := 0, false
	for i := 0; i < len(p); i++ {
		switch c := p[i]; {
		case c == '\\':
			i++
		case class:
			class = c != ']'
		case c == '[':
			class = true
			// "]" right after "[" or "[^" is an ordinary character.
			if i+1 < len(p) && p[i+1] == '^' {
				i++
			}
			if i+1 < len(p) && p[i+1] == ']' {
				i++
			}
		case c == '(':
			depth++
		case c == ')':
			depth--
		case c == '|' && depth == 0:
			return true
		}
	}
	return false
}

// nameValues adds the Windows form of program names. Canonical names have no
// ".exe" suffix, while Rapid7 keeps it.
func (e emitter) nameValues(values []string) []string {
	var out []string
	for _, v := range values {
		if e.os != "windows" {
			out = append(out, v)
		}
		if e.os != "linux" {
			out = append(out, withExe(v))
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func withExe(v string) string {
	if strings.HasSuffix(strings.ToLower(v), ".exe") {
		return v
	}
	return v + ".exe"
}

// nameRegex lets a pattern for a canonical name match the name with ".exe" too.
func nameRegex(p string) (string, error) {
	head := p
	if endsWithAnchor(p) {
		head = strings.TrimSuffix(p, "$")
	}
	if strings.Contains(strings.ReplaceAll(head, `\$`, ""), "$") || (head != p && hasTopLevelBar(p)) {
		return "", unsupported("the pattern %q cannot be extended to names that end in .exe; fix host.os to linux or simplify it", p)
	}
	if head == p {
		return p, nil
	}
	return head + `(?:\.exe)?$`, nil
}

// cidrLeaf renders networks. Only IPv4 is documented. Leaving IPv6 networks out
// would weaken the rule without a word, so the rule is refused instead.
func cidrLeaf(key, not string, values []string) (string, error) {
	nets := make([]string, len(values))
	for i, v := range values {
		p, err := netip.ParsePrefix(v)
		if err != nil {
			return "", err
		}
		if !p.Addr().Is4() || p.Bits() == 0 {
			return "", unsupported("LEQL documents IPv4 networks from /1 to /32 only, not %s", v)
		}
		nets[i] = "IP(" + p.Masked().String() + ")"
	}
	return key + " " + not + "IN [" + strings.Join(nets, ", ") + "]", nil
}

func numberLeaf(key string, x rules.Expr, neg bool) (string, error) {
	op := map[rules.Op]string{rules.OpEq: "=", rules.OpGTE: ">=", rules.OpLTE: "<="}[x.Op]
	if neg {
		op = map[rules.Op]string{rules.OpEq: "!=", rules.OpGTE: "<", rules.OpLTE: ">"}[x.Op]
	}
	if op == "" {
		return "", unsupported("%s is a number, and %s compares text", key, x.Op)
	}
	n, err := strconv.ParseFloat(x.Value, 64)
	if err != nil {
		return "", fmt.Errorf("%s: %q is not a number", key, x.Value)
	}
	return key + " " + op + " " + strconv.FormatFloat(n, 'f', -1, 64), nil
}

func statusLeaf(key string, x rules.Expr, neg bool) (string, error) {
	codes, err := ruleutil.StatusCodes(x)
	if err != nil {
		return "", err
	}
	list := make([]string, len(codes))
	for i, c := range codes {
		list[i] = strconv.Itoa(c)
	}
	return key + " " + map[bool]string{true: "NOT "}[neg] + "IN [" + strings.Join(list, ", ") + "]", nil
}
