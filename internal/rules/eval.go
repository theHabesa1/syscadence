package rules

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Matcher evaluates one rule over canonical events. It is the reference for
// what a rule means: backends are tested against it.
//
// A comparison on a field the event does not have is false, so its negation is
// true. SIEMs do not all agree on that for missing fields, so a rule that
// negates should also require the field where the difference matters.
type Matcher struct {
	match     predicate
	threshold *Threshold
}

type predicate func(ev map[string]string) bool

// NewMatcher compiles the expression of a rule.
func NewMatcher(r *Rule) (*Matcher, error) {
	if r.Match.IsZero() {
		return nil, fmt.Errorf("rules: %q has only native queries and cannot be evaluated", r.Name)
	}
	p, err := compileExpr(r.Match, 0)
	if err != nil {
		return nil, fmt.Errorf("rules: %q: %w", r.Name, err)
	}
	return &Matcher{match: p, threshold: r.Threshold}, nil
}

// Match reports whether a single event satisfies the expression, without the
// threshold.
func (m *Matcher) Match(ev map[string]string) bool { return m.match(ev) }

// Detect reports whether the rule fires on a set of events, including its
// threshold. Matching events that lack a group key are left out: nothing says
// whom they belong to.
func (m *Matcher) Detect(events []map[string]string) (bool, error) {
	var hits []map[string]string
	for _, ev := range events {
		if m.match(ev) {
			hits = append(hits, ev)
		}
	}
	if m.threshold == nil {
		return len(hits) > 0, nil
	}
	return m.threshold.reached(hits)
}

type observation struct {
	at    time.Time
	value string
}

func (t *Threshold) reached(hits []map[string]string) (bool, error) {
	groups := map[string][]observation{}
	timed := 0
	for _, ev := range hits {
		o := observation{}
		if s, ok := ev[TimeKey]; ok {
			at, err := time.Parse(time.RFC3339, s)
			if err != nil {
				return false, errors.New("rules: event time is not RFC 3339")
			}
			o.at = at
			timed++
		}
		key, complete := groupKey(ev, t.GroupBy)
		if !complete {
			continue
		}
		if t.Distinct != "" {
			v, ok := ev[t.Distinct]
			if !ok {
				continue
			}
			o.value = v
		}
		groups[key] = append(groups[key], o)
	}
	// Without any time, all events count as one moment. A mixture has no
	// sensible reading.
	if timed != 0 && timed != len(hits) {
		return false, errors.New("rules: either all matching events carry a time or none")
	}
	for _, obs := range groups {
		if t.windowReached(obs) {
			return true, nil
		}
	}
	return false, nil
}

// groupKey joins the group values with a length prefix, so that values which
// contain a separator cannot make two different groups look the same.
func groupKey(ev map[string]string, fields []string) (string, bool) {
	var b strings.Builder
	for _, f := range fields {
		v, ok := ev[f]
		if !ok {
			return "", false
		}
		fmt.Fprintf(&b, "%d:%s", len(v), v)
	}
	return b.String(), true
}

// windowReached slides a window over the observations. The window is the longest
// allowed distance between the first and the last event, both included.
func (t *Threshold) windowReached(obs []observation) bool {
	slices.SortStableFunc(obs, func(a, b observation) int { return a.at.Compare(b.at) })
	inWindow := map[string]int{}
	first := 0
	for i, o := range obs {
		inWindow[o.value]++
		for o.at.Sub(obs[first].at) > t.Window {
			old := obs[first].value
			if inWindow[old]--; inWindow[old] == 0 {
				delete(inWindow, old)
			}
			first++
		}
		n := i - first + 1
		if t.Distinct != "" {
			n = len(inWindow)
		}
		if n >= t.Count {
			return true
		}
	}
	return false
}

func compileExpr(e Expr, depth int) (predicate, error) {
	if depth > maxDepth {
		return nil, errors.New("expression is too deep")
	}
	switch {
	case len(e.All) > 0:
		ps, err := compileAll(e.All, depth)
		return func(ev map[string]string) bool {
			return !slices.ContainsFunc(ps, func(p predicate) bool { return !p(ev) })
		}, err
	case len(e.Any) > 0:
		ps, err := compileAll(e.Any, depth)
		return func(ev map[string]string) bool {
			return slices.ContainsFunc(ps, func(p predicate) bool { return p(ev) })
		}, err
	case e.Not != nil:
		p, err := compileExpr(*e.Not, depth+1)
		return func(ev map[string]string) bool { return !p(ev) }, err
	}
	if err := checkOperand(e); err != nil {
		return nil, err
	}
	test, err := compileOp(e)
	if err != nil {
		return nil, err
	}
	return func(ev map[string]string) bool {
		v, ok := ev[e.Field]
		return ok && test(v)
	}, nil
}

func compileAll(es []Expr, depth int) ([]predicate, error) {
	ps := make([]predicate, len(es))
	for i, e := range es {
		p, err := compileExpr(e, depth+1)
		if err != nil {
			return nil, err
		}
		ps[i] = p
	}
	return ps, nil
}

func compileOp(e Expr) (func(string) bool, error) {
	want := strings.ToLower(e.Value)
	list := make([]string, len(e.Values))
	for i, v := range e.Values {
		list[i] = strings.ToLower(v)
	}
	switch e.Op {
	case OpEq:
		return func(v string) bool { return strings.ToLower(v) == want }, nil
	case OpContains:
		return func(v string) bool { return strings.Contains(strings.ToLower(v), want) }, nil
	case OpStartsWith:
		return func(v string) bool { return strings.HasPrefix(strings.ToLower(v), want) }, nil
	case OpEndsWith:
		return func(v string) bool { return strings.HasSuffix(strings.ToLower(v), want) }, nil
	case OpIn:
		return func(v string) bool { return slices.Contains(list, strings.ToLower(v)) }, nil
	case OpContainsAny:
		return func(v string) bool {
			v = strings.ToLower(v)
			return slices.ContainsFunc(list, func(s string) bool { return strings.Contains(v, s) })
		}, nil
	case OpExists:
		return func(v string) bool { return v != "" }, nil
	case OpRegex:
		re, err := compileRegex(e.Value)
		if err != nil {
			return nil, err
		}
		return re.MatchString, nil
	case OpGTE, OpLTE:
		limit, err := strconv.ParseFloat(e.Value, 64)
		if err != nil {
			return nil, err
		}
		return func(v string) bool {
			n, err := strconv.ParseFloat(v, 64)
			if err != nil {
				return false
			}
			if e.Op == OpGTE {
				return n >= limit
			}
			return n <= limit
		}, nil
	case OpCIDR:
		nets := make([]netip.Prefix, len(e.Values))
		for i, c := range e.Values {
			p, err := netip.ParsePrefix(c)
			if err != nil {
				return nil, err
			}
			nets[i] = p.Masked()
		}
		return func(v string) bool {
			ip, err := netip.ParseAddr(v)
			if err != nil {
				return false
			}
			ip = ip.Unmap()
			return slices.ContainsFunc(nets, func(p netip.Prefix) bool { return p.Contains(ip) })
		}, nil
	}
	return nil, fmt.Errorf("unknown op %q", e.Op)
}

// RunTests evaluates the rule's own examples and reports every one that gives
// the wrong answer. Rules with only native queries have no tests to run.
func (r *Rule) RunTests() error {
	if r.Match.IsZero() {
		return nil
	}
	m, err := NewMatcher(r)
	if err != nil {
		return err
	}
	var errs []error
	for _, t := range r.Tests {
		got, err := m.Detect(t.Events)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: test %q: %w", r.Path, t.Name, err))
		} else if got != t.Match {
			errs = append(errs, fmt.Errorf("%s: test %q: rule fired = %v, want %v", r.Path, t.Name, got, t.Match))
		}
	}
	return errors.Join(errs...)
}
