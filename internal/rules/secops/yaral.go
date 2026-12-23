package secops

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/theHabesa1/syscadence/internal/rules"
	"github.com/theHabesa1/syscadence/internal/rules/gcp/ruleutil"
)

// quote writes a double-quoted YARA-L string.
func quote(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

// regex writes a regular expression literal that ignores case. A slash ends the
// literal, so every slash that is not escaped yet gets a backslash.
func regex(p string) string {
	var b strings.Builder
	b.WriteByte('/')
	for i := 0; i < len(p); i++ {
		if p[i] == '\\' && i+1 < len(p) {
			b.WriteByte(p[i])
			i++
		} else if p[i] == '/' {
			b.WriteByte('\\')
		}
		b.WriteByte(p[i])
	}
	b.WriteString("/ nocase")
	return b.String()
}

func alternatives(vals []string) string {
	out := make([]string, len(vals))
	for i, v := range vals {
		out[i] = regexp.QuoteMeta(v)
	}
	if len(out) == 1 {
		return out[0]
	}
	return "(?:" + strings.Join(out, "|") + ")"
}

func (s source) leaf(e rules.Expr) (string, error) {
	f, ok := s.fields[e.Field]
	if !ok {
		return "", ruleutil.Unsupported("there is no UDM field for %s", e.Field)
	}
	vals, err := ruleutil.Operands(e)
	if err != nil {
		return "", err
	}
	x := "$e." + f.path
	if f.repeated {
		x = "any " + x
	}
	switch f.kind {
	case kindMissing:
		return "", ruleutil.Unsupported("%s: %s", e.Field, f.reason)
	case kindInt, kindScore:
		return intLeaf(x, f.kind == kindScore, e, vals)
	case kindTextInt:
		return textIntLeaf(x, e.Op, vals)
	case kindPlatform:
		return platformLeaf(x, e.Op, vals)
	case kindStatus:
		return statusLeaf(x, e)
	case kindProgram:
		return shaped(x, e.Op, vals, programShape)
	case kindURL:
		return shaped(x, e.Op, vals, urlShape)
	}
	if f.prefix != "" {
		vals = optionalPrefix(e.Op, vals, f.prefix)
	}
	out, err := textLeaf(x, e.Op, vals)
	if err != nil || f.older == "" {
		return out, err
	}
	old, err := textLeaf("$e."+f.older, e.Op, vals)
	return ruleutil.Group([]string{out, old}, " or "), err
}

// optionalPrefix adds the long form of values that are compared from the start.
func optionalPrefix(op rules.Op, vals []string, prefix string) []string {
	if op != rules.OpEq && op != rules.OpIn && op != rules.OpStartsWith {
		return vals
	}
	out := make([]string, 0, 2*len(vals))
	for _, v := range vals {
		out = append(out, v, prefix+v)
	}
	return out
}

func textLeaf(x string, op rules.Op, vals []string) (string, error) {
	switch op {
	case rules.OpExists:
		return x + ` != ""`, nil
	case rules.OpEq, rules.OpIn:
		if len(vals) == 1 {
			return x + " = " + quote(vals[0]) + " nocase", nil
		}
		return x + " = " + regex("^"+alternatives(vals)+"$"), nil
	case rules.OpContains, rules.OpContainsAny:
		return x + " = " + regex(alternatives(vals)), nil
	case rules.OpStartsWith:
		return x + " = " + regex("^"+alternatives(vals)), nil
	case rules.OpEndsWith:
		return x + " = " + regex(alternatives(vals)+"$"), nil
	case rules.OpRegex:
		return x + " = " + regex(vals[0]), nil
	case rules.OpGTE, rules.OpLTE:
		return textIntLeaf(x, op, vals)
	case rules.OpCIDR:
		parts := make([]string, len(vals))
		for i, v := range vals {
			parts[i] = "net.ip_in_range_cidr(" + x + ", " + quote(v) + ")"
		}
		return ruleutil.Group(parts, " or "), nil
	}
	return "", ruleutil.Unsupported("operator %q", op)
}

// textIntLeaf compares a number that is stored as text. cast.as_int returns 0
// for text that is not a number, so "at most" also asks for a value.
func textIntLeaf(x string, op rules.Op, vals []string) (string, error) {
	if op != rules.OpGTE && op != rules.OpLTE {
		return textLeaf(x, op, vals)
	}
	if !whole(vals[0]) {
		return "", ruleutil.Unsupported("a comparison with %s, which is not a whole number", vals[0])
	}
	if strings.HasPrefix(x, "any ") {
		return "", ruleutil.Unsupported("a numeric comparison on a repeated field")
	}
	if op == rules.OpGTE {
		return "cast.as_int(" + x + ") >= " + vals[0], nil
	}
	return "(" + x + ` != "" and cast.as_int(` + x + ") <= " + vals[0] + ")", nil
}

func whole(s string) bool {
	return s != "" && len(s) < 10 && !strings.ContainsFunc(s, func(r rune) bool { return r < '0' || r > '9' })
}

// intLeaf compares an integer field. UDM returns 0 for a missing number; a
// score is always there, for other fields 0 means "unknown".
func intLeaf(x string, always bool, e rules.Expr, vals []string) (string, error) {
	for _, v := range vals {
		if !whole(v) {
			return "", ruleutil.Unsupported("%s is a whole number and cannot be compared with %q", e.Field, v)
		}
	}
	switch e.Op {
	case rules.OpExists:
		return x + " != 0", nil
	case rules.OpGTE:
		return x + " >= " + vals[0], nil
	case rules.OpLTE:
		if always {
			return x + " <= " + vals[0], nil
		}
		return "(" + x + " > 0 and " + x + " <= " + vals[0] + ")", nil
	case rules.OpEq, rules.OpIn:
		parts := make([]string, len(vals))
		for i, v := range vals {
			parts[i] = x + " = " + v
		}
		return ruleutil.Group(parts, " or "), nil
	}
	return "", ruleutil.Unsupported("%s is a number, and %s compares text", e.Field, e.Op)
}

func statusLeaf(x string, e rules.Expr) (string, error) {
	if e.Op == rules.OpExists {
		return "(" + x + ` != "" and ` + x + ` != "0")`, nil
	}
	codes, err := ruleutil.StatusCodes(e)
	if err != nil {
		return "", err
	}
	parts := make([]string, len(codes))
	for i, c := range codes {
		parts[i] = fmt.Sprintf(`%s = "%d"`, x, c)
	}
	return ruleutil.Group(parts, " or "), nil
}

// platformLeaf compares an enumerated field, on which nocase is not allowed.
func platformLeaf(x string, op rules.Op, vals []string) (string, error) {
	if op != rules.OpEq && op != rules.OpIn {
		return "", ruleutil.Unsupported("host.os supports eq and in only")
	}
	names := map[string]string{"linux": "LINUX", "windows": "WINDOWS", "macos": "MAC", "darwin": "MAC"}
	parts := make([]string, len(vals))
	for i, v := range vals {
		name, ok := names[strings.ToLower(v)]
		if !ok {
			return "", ruleutil.Unsupported("UDM has no platform for %q", v)
		}
		parts[i] = x + ` = "` + name + `"`
	}
	return ruleutil.Group(parts, " or "), nil
}

// shape describes a value that is one part of a longer field. The parts are
// regular expressions; middle stands for the rest of the value itself.
type shape struct {
	start, middle, end string
	// slash is set when the value itself always starts with a slash.
	slash bool
	trim  string
	// capture reads the value out of the field with its one group. It is used
	// where the value itself is needed: for counting, and for a rule's own
	// pattern, whose anchors mean the ends of the value.
	capture string
	// whole also reads what belongs to the value in some logs only: the query
	// after a path. Rules do not say whether it is part of the path, so a pattern
	// may match either form.
	whole string
}

var (
	// A program name is the last part of a path, with or without ".exe".
	programShape = shape{
		start: `(?:^|[/\\])`, middle: `[^/\\]*`, end: `(?:\.exe)?$`, trim: ".exe",
		capture: `([^/\\]+?)(?:\.[eE][xX][eE])?$`,
	}
	// A path is the part of a URL between the host and the query. Some parsers
	// store the path alone, so scheme and host are optional.
	urlShape = shape{
		start: `^(?:[a-z][a-z0-9+.-]*://[^/?#]*)?`, middle: `[^?#]*`, end: `(?:[?#].*)?$`, slash: true,
		capture: `^(?:[a-zA-Z][a-zA-Z0-9+.-]*://[^/?#]*)?([^?#]*)`,
		whole:   `^(?:[a-zA-Z][a-zA-Z0-9+.-]*://[^/?#]*)?([^#]*)`,
	}
)

// value is a YARA-L expression for the value alone.
func (s shape) value(x string) string { return capture(x, s.capture) }

func capture(x, pattern string) string { return "re.capture(" + x + ", `" + pattern + "`)" }

func shaped(x string, op rules.Op, vals []string, s shape) (string, error) {
	if op == rules.OpExists {
		return x + ` != ""`, nil
	}
	if op == rules.OpRegex {
		if strings.Contains(vals[0], "`") {
			return "", ruleutil.Unsupported("the pattern contains a back quote")
		}
		parts := []string{"re.regex(" + s.value(x) + ", `" + vals[0] + "`) nocase"}
		if s.whole != "" {
			parts = append(parts, "re.regex("+capture(x, s.whole)+", `"+vals[0]+"`) nocase")
		}
		return ruleutil.Group(parts, " or "), nil
	}
	trimmed := make([]string, len(vals))
	for i, v := range vals {
		trimmed[i] = v
		if s.trim != "" && (op == rules.OpEq || op == rules.OpIn || op == rules.OpEndsWith) {
			trimmed[i] = strings.TrimSuffix(strings.ToLower(v), s.trim)
		}
	}
	switch op {
	case rules.OpEq, rules.OpIn, rules.OpStartsWith:
		for _, v := range trimmed {
			if s.slash && !strings.HasPrefix(v, "/") {
				return "", ruleutil.Unsupported("a path starts with a slash and %q does not", v)
			}
		}
		rest := s.end
		if op == rules.OpStartsWith {
			rest = s.middle + s.end
		}
		return x + " = " + regex(s.start+alternatives(trimmed)+rest), nil
	case rules.OpContains, rules.OpContainsAny:
		if s.whole != "" {
			// The value may also be in the query.
			s.middle = `[^#]*`
			return x + " = " + regex(s.start+s.inside(trimmed)), nil
		}
		return x + " = " + regex(s.start+s.inside(trimmed)+s.middle+s.end), nil
	case rules.OpEndsWith:
		return x + " = " + regex(s.start+s.inside(trimmed)+s.end), nil
	}
	return "", ruleutil.Unsupported("operator %q on a part of a longer field", op)
}

// inside matches values that may start later than the shape does. In a URL the
// text before them has to begin with the slash of the path. The expression
// could otherwise stop in the middle of the host name and match the rest of it.
func (s shape) inside(vals []string) string {
	if !s.slash {
		return s.middle + alternatives(vals)
	}
	var slashed, others, parts []string
	for _, v := range vals {
		if strings.HasPrefix(v, "/") {
			slashed = append(slashed, v)
		} else {
			others = append(others, v)
		}
	}
	if len(slashed) > 0 {
		parts = append(parts, "(?:/"+s.middle+")?"+alternatives(slashed))
	}
	if len(others) > 0 {
		parts = append(parts, "/"+s.middle+alternatives(others))
	}
	if len(parts) == 1 {
		return parts[0]
	}
	return "(?:" + strings.Join(parts, "|") + ")"
}
