package rapid7

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// This file is a small LEQL interpreter for the subset the backend emits. It
// follows the published reference and lets the tests run a compiled query on an
// event and compare the answer with the reference evaluator of package rules.
// It says nothing about how a real tenant treats what the reference leaves open.

type leqlQuery struct {
	from  map[string]string
	where leqlExpr
}

type leqlExpr func(ev map[string]any) bool

type leqlParser struct {
	in  string
	pos int
	// fullMatch evaluates /re/ against the whole value instead of a part of it,
	// because the documentation can be read either way.
	fullMatch bool
}

func parseLEQL(s string, fullMatch bool) (q leqlQuery, err error) {
	p := &leqlParser{in: s, fullMatch: fullMatch}
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("%v at offset %d of %s", r, p.pos, s)
		}
	}()
	p.expect("from")
	p.expect("(")
	p.expect("event_type")
	p.expect("=")
	q.from = map[string]string{"event_type": p.quoted()}
	p.expect(")")
	p.expect("where")
	p.expect("(")
	q.where = p.or()
	p.expect(")")
	if p.skip(); p.pos != len(p.in) {
		panic("text after the query")
	}
	return q, nil
}

func (p *leqlParser) skip() {
	for p.pos < len(p.in) && (p.in[p.pos] == ' ' || p.in[p.pos] == '\n') {
		p.pos++
	}
}

func (p *leqlParser) accept(tok string) bool {
	p.skip()
	if strings.HasPrefix(p.in[p.pos:], tok) {
		p.pos += len(tok)
		return true
	}
	return false
}

// word accepts a keyword that ends at a blank or a line break.
func (p *leqlParser) word(w string) bool { return p.accept(w+" ") || p.accept(w+"\n") }

func (p *leqlParser) expect(tok string) {
	if !p.accept(tok) {
		panic("expected " + tok)
	}
}

func (p *leqlParser) or() leqlExpr {
	parts := []leqlExpr{p.and()}
	for p.word("OR") {
		parts = append(parts, p.and())
	}
	return func(ev map[string]any) bool {
		return slices.ContainsFunc(parts, func(e leqlExpr) bool { return e(ev) })
	}
}

func (p *leqlParser) and() leqlExpr {
	parts := []leqlExpr{p.term()}
	for p.word("AND") {
		parts = append(parts, p.term())
	}
	return func(ev map[string]any) bool {
		return !slices.ContainsFunc(parts, func(e leqlExpr) bool { return !e(ev) })
	}
}

var keyRE = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_.]*`)

func (p *leqlParser) term() leqlExpr {
	if p.accept("(") {
		e := p.or()
		p.expect(")")
		return e
	}
	p.skip()
	key := keyRE.FindString(p.in[p.pos:])
	if key == "" {
		panic("expected a key")
	}
	p.pos += len(key)
	neg := p.word("NOT")
	test := p.comparison()
	return func(ev map[string]any) bool {
		v, ok := lookup(ev, key)
		return (ok && test(v)) != neg
	}
}

func (p *leqlParser) comparison() func(string) bool {
	for _, op := range []string{"ICONTAINS-ANY", "ISTARTS-WITH-ANY", "ICONTAINS", "ISTARTS-WITH", "IIN", "IN"} {
		if !p.accept(op + " ") {
			continue
		}
		var tests []func(string) bool
		if strings.HasSuffix(op, "-ANY") || strings.HasSuffix(op, "IN") {
			p.expect("[")
			for {
				tests = append(tests, p.operand(op))
				if !p.accept(",") {
					break
				}
			}
			p.expect("]")
		} else {
			tests = append(tests, p.operand(op))
		}
		return func(v string) bool {
			return slices.ContainsFunc(tests, func(t func(string) bool) bool { return t(v) })
		}
	}
	for _, op := range []string{">=", "<=", "!=", ">", "<", "="} {
		if !p.accept(op) {
			continue
		}
		p.skip()
		if op == "=" && (p.in[p.pos] == '/' || p.in[p.pos] == '"') {
			return p.operand("IN")
		}
		want := p.number()
		return func(v string) bool {
			n, err := strconv.ParseFloat(v, 64)
			if err != nil {
				return false
			}
			return map[string]bool{">=": n >= want, "<=": n <= want, "!=": n != want, ">": n > want, "<": n < want, "=": n == want}[op]
		}
	}
	panic("expected an operator")
}

func (p *leqlParser) operand(op string) func(string) bool {
	p.skip()
	switch c := p.in[p.pos]; {
	case c == '/':
		return p.regex()
	case strings.HasPrefix(p.in[p.pos:], "IP("):
		p.pos += 3
		end := strings.IndexByte(p.in[p.pos:], ')')
		n := netip.MustParsePrefix(p.in[p.pos : p.pos+end])
		p.pos += end + 1
		return func(v string) bool {
			ip, err := netip.ParseAddr(v)
			return err == nil && n.Contains(ip)
		}
	case c == '"' || c == '\'':
		want := p.quoted()
		if strings.Contains(want, "${") {
			panic("a value that LEQL reads as a variable")
		}
		if strings.HasPrefix(op, "I") && op != "IN" {
			lower := strings.ToLower(want)
			return func(v string) bool {
				v = strings.ToLower(v)
				switch {
				case strings.HasPrefix(op, "ICONTAINS"):
					return strings.Contains(v, lower)
				case strings.HasPrefix(op, "ISTARTS"):
					return strings.HasPrefix(v, lower)
				}
				return v == lower
			}
		}
		return func(v string) bool { return v == want }
	default:
		want := p.number()
		return func(v string) bool { n, err := strconv.ParseFloat(v, 64); return err == nil && n == want }
	}
}

func (p *leqlParser) quoted() string {
	p.skip()
	for _, q := range []string{"'''", `"`, "'"} {
		if strings.HasPrefix(p.in[p.pos:], q) {
			p.pos += len(q)
			end := strings.Index(p.in[p.pos:], q)
			if end < 0 {
				panic("open quotation mark")
			}
			s := p.in[p.pos : p.pos+end]
			p.pos += end + len(q)
			return s
		}
	}
	panic("expected a quotation mark")
}

func (p *leqlParser) number() float64 {
	p.skip()
	end := p.pos
	for end < len(p.in) && strings.IndexByte("0123456789.-", p.in[end]) >= 0 {
		end++
	}
	n, err := strconv.ParseFloat(p.in[p.pos:end], 64)
	if err != nil {
		panic("expected a number")
	}
	p.pos = end
	return n
}

func (p *leqlParser) regex() func(string) bool {
	p.expect("/")
	start := p.pos
	for p.in[p.pos] != '/' {
		if p.in[p.pos] == '\\' {
			p.pos++
		}
		p.pos++
	}
	pattern := p.in[start:p.pos]
	p.pos++
	if p.accept("i") {
		pattern = "(?i)" + pattern
	}
	if p.fullMatch {
		pattern = "^(?:" + pattern + ")$"
	}
	return regexp.MustCompile(pattern).MatchString
}

func lookup(ev map[string]any, key string) (string, bool) {
	var v any = ev
	for part := range strings.SplitSeq(key, ".") {
		m, ok := v.(map[string]any)
		if !ok {
			return "", false
		}
		if v, ok = m[part]; !ok {
			return "", false
		}
	}
	if _, nested := v.(map[string]any); nested {
		return "", false
	}
	return fmt.Sprint(v), true
}

// evalLEQL runs a compiled query on an event under both readings of a regular
// expression and fails if they differ.
func evalLEQL(leql, eventType string, ev map[string]any) (bool, error) {
	var got [2]bool
	for i, full := range []bool{false, true} {
		q, err := parseLEQL(leql, full)
		if err != nil {
			return false, err
		}
		got[i] = q.from["event_type"] == eventType && q.where(ev)
	}
	if got[0] != got[1] {
		return false, errors.New("the answer depends on whether /re/ matches a part or the whole value: " + leql)
	}
	return got[0], nil
}
