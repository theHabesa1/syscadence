// Package rapid7 compiles rules for Rapid7 InsightIDR (SIEM): custom detection
// rules in LEQL for the import API and for Terraform, and Log Search queries
// for hunting.
//
// A custom detection rule looks at one event. A window is a separate threshold
// object, not a part of the query, so Query returns the LEQL text only and the
// bundle adds the threshold.
package rapid7

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/theHabesa1/syscadence/internal/rules"
	"github.com/theHabesa1/syscadence/internal/verdict"
)

// Name is the key of this backend in Rule.Native, Rule.Exclude and the CLI.
const Name = "rapid7"

// Limits of custom detection rules:
// https://docs.rapid7.com/insightidr/custom-detection-rules/
const (
	maxGroupKeys = 3
	maxMatches   = 5000
	maxWindow    = 24 * time.Hour
)

type backend struct{}

// New returns the backend.
func New() rules.Backend { return backend{} }

func (backend) Name() string { return Name }

// Query renders the LEQL of a custom detection rule on one line.
func (backend) Query(r *rules.Rule) (string, error) {
	return query(r, " AND ")
}

// query joins the outermost conditions with sep.
func query(r *rules.Rule, sep string) (string, error) {
	if _, err := newThreshold(r); err != nil {
		return "", err
	}
	if native := strings.TrimSpace(r.Native[Name]); native != "" {
		return native, nil
	}
	t, ok := targets[r.Source]
	if !ok {
		return "", unsupported("there is no Rapid7 event type for source %s", r.Source)
	}
	where, err := whereParts(r)
	if err != nil {
		return "", err
	}
	open, end := "where(", ")"
	if strings.Contains(sep, "\n") {
		open, end = "\nwhere(\n  ", "\n)"
	} else {
		open = " " + open
	}
	return fmt.Sprintf(`from(event_type = "%s")`, t.eventType) + open + strings.Join(where, sep) + end, nil
}

// whereParts renders the conditions that are joined with AND.
func whereParts(r *rules.Rule) ([]string, error) {
	if r.Match.IsZero() {
		return nil, unsupported("the rule has native queries only, and none for %s", Name)
	}
	os, _ := rules.SplitOS(r.Match)
	parts, err := emitter{fields: targets[r.Source].fields, os: os}.conjuncts(r.Match)
	if err != nil {
		return nil, err
	}
	if r.Source == rules.SourceVerdict {
		// All custom logs share one event type, so our records name themselves.
		parts = slices.Concat([]string{
			fmt.Sprintf(`vendor = "%s"`, verdict.Vendor),
			fmt.Sprintf(`event_kind = "%s"`, verdict.EventKind),
		}, parts)
	}
	return parts, nil
}

// threshold is the object of the import API. Condition is a range of match
// numbers that produce a detection. "6..6" is meant to fire once per window, on
// the sixth match: the API documents the range form ("..5", "2..50"), and the
// Terraform documentation defines min and max as the first and the last match
// that produce a detection. That both mean the same was not checked.
type threshold struct {
	GroupBy   []string `json:"group_by"`
	CountBy   []string `json:"count_by"`
	Timespan  string   `json:"timespan"`
	Condition string   `json:"condition"`

	count int
}

func newThreshold(r *rules.Rule) (*threshold, error) {
	t := r.Threshold
	if t == nil {
		return nil, nil
	}
	switch {
	case len(t.GroupBy) > maxGroupKeys:
		return nil, unsupported("a threshold can group by %d keys at most", maxGroupKeys)
	case t.Window > maxWindow:
		return nil, unsupported("a threshold window can last 24 hours at most")
	case t.Count > maxMatches:
		return nil, unsupported("a threshold can count %d matches at most", maxMatches)
	case t.Count < 1 || t.Window < time.Second:
		return nil, errors.New("threshold needs a positive count and a window of a second or more")
	}
	out := &threshold{GroupBy: []string{}, CountBy: []string{}, Timespan: timespan(t.Window), count: t.Count}
	out.Condition = fmt.Sprintf("%d..%d", t.Count, t.Count)
	for _, g := range t.GroupBy {
		key, err := thresholdKey(r.Source, g)
		if err != nil {
			return nil, err
		}
		out.GroupBy = append(out.GroupBy, key)
	}
	if t.Distinct != "" {
		key, err := thresholdKey(r.Source, t.Distinct)
		if err != nil {
			return nil, err
		}
		out.CountBy = append(out.CountBy, key)
	}
	return out, nil
}

func thresholdKey(s rules.Source, canonical string) (string, error) {
	f, ok := targets[s].fields[canonical]
	if !ok {
		return "", unsupported("there is no Rapid7 key for %s", canonical)
	}
	return f.key, nil
}

// timespan uses the form of the published examples: 10s, 5m, 24h.
func timespan(d time.Duration) string {
	switch {
	case d%time.Hour == 0:
		return fmt.Sprintf("%dh", d/time.Hour)
	case d%time.Minute == 0:
		return fmt.Sprintf("%dm", d/time.Minute)
	default:
		return fmt.Sprintf("%ds", d/time.Second)
	}
}

// huntQuery renders a Log Search statement for the same condition. It has no
// from() clause, because the analyst picks the logs, and it can count, which
// rules cannot. The count covers the whole search period and not one window, so
// it finds more than the rule does.
func huntQuery(r *rules.Rule) (string, error) {
	where, err := whereParts(r)
	if err != nil {
		return "", err
	}
	q := "where(" + strings.Join(where, " AND ") + ")"
	t, err := newThreshold(r)
	if err != nil || t == nil {
		return q, err
	}
	if len(t.CountBy) == 0 {
		return fmt.Sprintf("%s groupby(%s) calculate(count) having(count >= %d) sort(desc) limit(100)",
			q, strings.Join(t.GroupBy, ", "), t.count), nil
	}
	unique := "unique:" + t.CountBy[0]
	return fmt.Sprintf("%s groupby(%s) calculate(%s) having(%s >= %d) sort(desc) limit(100)",
		q, strings.Join(t.GroupBy, ", "), unique, unique, t.count), nil
}
