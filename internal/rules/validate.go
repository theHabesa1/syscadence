package rules

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Limits on the shape of an expression. They are far above what a readable rule
// needs and keep recursion bounded.
const (
	maxDepth = 12
	maxNodes = 256
)

// TimeKey is the one key a test event may carry besides canonical fields. It
// holds an RFC 3339 time and is used for threshold windows only.
const TimeKey = "time"

// Targets lists the backend names that Native and Exclude may use. A typing
// error there would otherwise ship a rule to a SIEM it was meant to skip.
var Targets = []string{"rapid7", "sentinel", "secops", "gcp", "sigma"}

var (
	uuidRE   = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	attackRE = regexp.MustCompile(`^T[0-9]{4}(\.[0-9]{3})?$`)

	statuses   = []string{"experimental", "test", "stable"}
	severities = []string{"low", "medium", "high", "critical"}

	// tactics uses the spelling the target SIEMs accept. ATT&CK v19 split
	// Defense Evasion into Stealth and Defense Impairment; the older name stays
	// because SIEM schemas still use it. The Sigma backend translates it.
	tactics = []string{
		"Reconnaissance", "ResourceDevelopment", "InitialAccess", "Execution", "Persistence",
		"PrivilegeEscalation", "DefenseEvasion", "CredentialAccess", "Discovery", "LateralMovement",
		"Collection", "CommandAndControl", "Exfiltration", "Impact",
	}
)

// Validate checks everything that does not need another rule: metadata,
// expression, threshold and the presence of tests. It reports all problems.
func (r *Rule) Validate() error {
	var errs []error
	add := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }

	if !uuidRE.MatchString(r.ID) {
		add("id: %q is not a lower-case UUID", r.ID)
	}
	if r.Name == "" || strings.ContainsAny(r.Name, "\r\n") {
		add("name: must be one non-empty line")
	}
	if r.Description == "" {
		add("description: is missing")
	}
	oneOf(add, "status", r.Status, statuses)
	oneOf(add, "severity", r.Severity, severities)
	if len(r.Attack) == 0 {
		add("attack: at least one technique id is needed")
	}
	for _, a := range r.Attack {
		if !attackRE.MatchString(a) {
			add("attack: %q is not a technique id such as T1059 or T1059.004", a)
		}
	}
	if len(r.Tactics) == 0 {
		add("tactics: at least one tactic is needed")
	}
	for _, t := range r.Tactics {
		oneOf(add, "tactics", t, tactics)
	}
	if !hasText(r.FalsePositives) {
		add("false_positives: name at least one real benign cause")
	}
	if len(r.References) == 0 {
		add("references: at least one is needed")
	}
	for _, ref := range r.References {
		if u, err := url.Parse(ref); err != nil || u.Scheme != "https" || u.Host == "" {
			add("references: %q is not an https URL", ref)
		}
	}
	for name, text := range r.Native {
		oneOf(add, "native", name, Targets)
		if strings.TrimSpace(text) == "" {
			add("native.%s: query is empty", name)
		}
	}
	for name, reason := range r.Exclude {
		oneOf(add, "exclude", name, Targets)
		if strings.TrimSpace(reason) == "" {
			add("exclude.%s: a reason is needed", name)
		}
	}

	allowed, ok := Fields[r.Source]
	if !ok {
		add("source: unknown source %q", r.Source)
		return errors.Join(errs...) // the remaining checks need the field list
	}
	v := &exprValidator{allowed: allowed, source: r.Source}
	if r.Match.IsZero() {
		if len(r.Native) == 0 {
			add("match: is missing and there is no native query")
		}
		// A test nobody can run would look like proof that the rule works.
		if len(r.Tests) > 0 || r.Threshold != nil {
			add("tests, threshold: a rule with only native queries cannot use them")
		}
	} else {
		errs = append(errs, v.expr("match", r.Match, 0)...)
		errs = append(errs, v.threshold(r.Threshold)...)
		errs = append(errs, v.tests(r.Tests, r.Threshold != nil)...)
	}
	return errors.Join(errs...)
}

func oneOf(add func(string, ...any), key, value string, allowed []string) {
	if !slices.Contains(allowed, value) {
		add("%s: %q is not one of %s", key, value, strings.Join(allowed, ", "))
	}
}

func hasText(items []string) bool {
	return len(items) > 0 && !slices.ContainsFunc(items, func(s string) bool { return strings.TrimSpace(s) == "" })
}

type exprValidator struct {
	source  Source
	allowed []string
	nodes   int
}

func (v *exprValidator) field(at, name string) error {
	if !slices.Contains(v.allowed, name) {
		return fmt.Errorf("%s: field %q does not exist for source %s", at, name, v.source)
	}
	return nil
}

func (v *exprValidator) expr(at string, e Expr, depth int) []error {
	v.nodes++
	if depth > maxDepth || v.nodes > maxNodes {
		return []error{fmt.Errorf("%s: expression is too large", at)}
	}
	kinds := 0
	for _, set := range []bool{len(e.All) > 0, len(e.Any) > 0, e.Not != nil, e.Field != ""} {
		if set {
			kinds++
		}
	}
	if kinds != 1 {
		return []error{fmt.Errorf("%s: exactly one of all, any, not or field is needed", at)}
	}
	if e.Field == "" && (e.Op != "" || e.Value != "" || len(e.Values) > 0 || e.Catalog != "") {
		return []error{fmt.Errorf("%s: op, value, values and catalog need a field", at)}
	}
	var errs []error
	for i, c := range e.All {
		errs = append(errs, v.expr(fmt.Sprintf("%s.all[%d]", at, i), c, depth+1)...)
	}
	for i, c := range e.Any {
		errs = append(errs, v.expr(fmt.Sprintf("%s.any[%d]", at, i), c, depth+1)...)
	}
	if e.Not != nil {
		errs = append(errs, v.expr(at+".not", *e.Not, depth+1)...)
	}
	if e.Field != "" {
		if err := v.field(at, e.Field); err != nil {
			errs = append(errs, err)
		}
		if err := checkOperand(e); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", at, err))
		}
	}
	return errs
}

func checkOperand(e Expr) error {
	single, list := e.Value != "", len(e.Values) > 0
	switch e.Op {
	case OpIn, OpContainsAny, OpCIDR:
		if single || !list || slices.Contains(e.Values, "") {
			return fmt.Errorf("op %s needs values (or catalog) without empty entries, and no value", e.Op)
		}
	case OpEq, OpContains, OpStartsWith, OpEndsWith, OpRegex, OpGTE, OpLTE:
		if !single || list {
			return fmt.Errorf("op %s needs one non-empty value", e.Op)
		}
	case OpExists:
		if single || list {
			return errors.New("op exists takes no value")
		}
	default:
		return fmt.Errorf("unknown op %q", e.Op)
	}
	switch e.Op {
	case OpRegex:
		if _, err := compileRegex(e.Value); err != nil {
			return err
		}
	case OpGTE, OpLTE:
		if _, err := strconv.ParseFloat(e.Value, 64); err != nil {
			return fmt.Errorf("op %s needs a number, not %q", e.Op, e.Value)
		}
	case OpCIDR:
		for _, c := range e.Values {
			if _, err := netip.ParsePrefix(c); err != nil {
				return fmt.Errorf("op cidr: %w", err)
			}
		}
	}
	return nil
}

// compileRegex applies the contract of OpRegex: RE2, unanchored, any case.
func compileRegex(pattern string) (*regexp.Regexp, error) {
	return regexp.Compile("(?i)" + pattern)
}

func (v *exprValidator) threshold(t *Threshold) []error {
	if t == nil {
		return nil
	}
	var errs []error
	if len(t.GroupBy) == 0 {
		errs = append(errs, errors.New("threshold: group_by is missing"))
	}
	for i, f := range t.GroupBy {
		if err := v.field("threshold.group_by", f); err != nil {
			errs = append(errs, err)
		}
		if slices.Contains(t.GroupBy[:i], f) {
			errs = append(errs, fmt.Errorf("threshold.group_by: %q is listed twice", f))
		}
	}
	if t.Distinct != "" {
		if err := v.field("threshold.distinct", t.Distinct); err != nil {
			errs = append(errs, err)
		}
		if slices.Contains(t.GroupBy, t.Distinct) {
			errs = append(errs, errors.New("threshold.distinct: also in group_by, so the count could never pass 1"))
		}
	}
	if t.Count < 2 {
		errs = append(errs, errors.New("threshold: count must be 2 or more; leave the threshold out for single events"))
	}
	if t.Window <= 0 || t.Window%time.Second != 0 {
		errs = append(errs, errors.New("threshold: window must be a positive number of whole seconds, such as 10m"))
	}
	return errs
}

func (v *exprValidator) tests(tests []Test, windowed bool) []error {
	var errs []error
	positive, negative := false, false
	for i, t := range tests {
		at := fmt.Sprintf("tests[%d]", i)
		if strings.TrimSpace(t.Name) == "" {
			errs = append(errs, fmt.Errorf("%s: name is missing", at))
		}
		if len(t.Events) == 0 {
			errs = append(errs, fmt.Errorf("%s: events are missing", at))
		}
		positive, negative = positive || t.Match, negative || !t.Match
		for _, ev := range t.Events {
			for k := range ev {
				if k == TimeKey {
					if !windowed {
						errs = append(errs, fmt.Errorf("%s: time has no effect without a threshold", at))
					}
					continue
				}
				if err := v.field(at, k); err != nil {
					errs = append(errs, err)
				}
			}
		}
	}
	if !positive || !negative {
		errs = append(errs, errors.New("tests: at least one that matches and one that does not are needed"))
	}
	return errs
}
