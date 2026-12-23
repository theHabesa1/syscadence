// Package sentinel compiles rules to KQL for Microsoft Sentinel and packs them
// as scheduled analytics rules.
package sentinel

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/theHabesa1/syscadence/internal/rules"
	"github.com/theHabesa1/syscadence/internal/rules/gcp/ruleutil"
)

// Name is the key of this backend in Rule.Native and Rule.Exclude.
const Name = "sentinel"

// maxQuery is the longest query a scheduled rule accepts.
// https://learn.microsoft.com/en-us/azure/sentinel/scheduled-rules-overview
const maxQuery = 10000

type backend struct{}

// New returns the Microsoft Sentinel backend.
func New() rules.Backend { return backend{} }

func (backend) Name() string { return Name }

// Query renders the KQL of one rule. It is written for a scheduled rule with
// the frequency and lookback that Bundle sets: Sentinel limits TimeGenerated to
// the lookback, and the query itself drops records that an earlier run has
// already seen.
func (backend) Query(r *rules.Rule) (string, error) {
	q, err := compile(r)
	if err != nil {
		return "", err
	}
	return q.text, nil
}

// query is a compiled rule with what the packaging needs to know about it.
type query struct {
	text     string
	native   bool
	schedule schedule
}

func compile(r *rules.Rule) (query, error) {
	native, err := ruleutil.Prepare(r, Name)
	if err != nil {
		return query{}, err
	}
	if native != "" {
		native = strings.ReplaceAll(native, "\r\n", "\n")
		s, err := nativeSchedule(native)
		if err != nil {
			return query{}, err
		}
		return checked(query{native, true, s})
	}
	t := tables[r.Source]
	if negates(r.Match, "host.os", false) {
		return query{}, ruleutil.Unsupported("DeviceProcessEvents has no column for the operating system, so it cannot be excluded")
	}
	s, err := scheduleFor(r)
	if err != nil {
		return query{}, err
	}
	filter, err := t.filterLines(r.Match)
	if err != nil {
		return query{}, err
	}
	var text string
	if r.Threshold == nil {
		text = t.single(r, filter, s)
	} else {
		if text, err = t.windowed(r.Threshold, filter, s); err != nil {
			return query{}, err
		}
	}
	return checked(query{text, false, s})
}

func checked(q query) (query, error) {
	if n := utf8.RuneCountInString(q.text); n > maxQuery {
		return query{}, ruleutil.Unsupported("the query has %d characters and a Sentinel rule takes %d", n, maxQuery)
	}
	flat := strings.Join(strings.Fields(q.text), " ")
	for _, banned := range []string{"search *", "union *"} {
		if strings.Contains(flat, banned) {
			return query{}, ruleutil.Unsupported("a Sentinel rule must not contain %q", banned)
		}
	}
	return q, nil
}

// negates reports whether a field is used below a "not".
func negates(e rules.Expr, field string, below bool) bool {
	if e.Field == field {
		return below
	}
	for _, part := range append(append([]rules.Expr{}, e.All...), e.Any...) {
		if negates(part, field, below) {
			return true
		}
	}
	return e.Not != nil && negates(*e.Not, field, true)
}

// filterLines puts each part of a conjunction on its own line.
func (t table) filterLines(e rules.Expr) ([]string, error) {
	var lines []string
	if t.filter != "" {
		lines = append(lines, "| where "+t.filter)
	}
	for _, part := range ruleutil.TopLevel(e) {
		p, err := t.where(part)
		if err != nil {
			return nil, err
		}
		lines = append(lines, "| where "+p)
	}
	return lines, nil
}

// single reports every matching record once, in the run after it arrived.
func (t table) single(r *rules.Rule, filter []string, s schedule) string {
	lines := []string{t.name, "| where ingestion_time() > ago(" + kqlSpan(s.frequency) + ")"}
	lines = append(lines, filter...)
	if r.Source == rules.SourceVerdict {
		// The engine sends a verdict again when it grows. Report the latest.
		lines = append(lines,
			"| summarize arg_max(Revision, *) by VerdictId",
			`| extend AlertSeverity = case(VerdictSeverity in~ ("critical", "high"), "High", VerdictSeverity =~ "medium", "Medium", VerdictSeverity =~ "low", "Low", "Informational")`)
	}
	if added := t.computedColumns(); len(added) > 0 {
		lines = append(lines, "| extend "+strings.Join(added, ",\n    "))
	}
	return strings.Join(lines, "\n")
}

// computedColumns names the expressions that entities and details refer to.
func (t table) computedColumns() []string {
	var out []string
	for _, f := range slices.Sorted(maps.Keys(t.fields)) {
		if c := t.fields[f]; c.computed() && c.kind != kindOS && t.refersTo(c.name) {
			out = append(out, c.name+" = "+c.expr)
		}
	}
	return out
}

func (t table) refersTo(column string) bool {
	for _, d := range t.details {
		if d[1] == column {
			return true
		}
	}
	for _, e := range t.entities {
		for _, f := range e.fields {
			if f[1] == column {
				return true
			}
		}
	}
	return false
}

// schedule is how often a rule runs and how far back it looks.
type schedule struct {
	frequency, period time.Duration
}

const (
	// late is how long a record may take to arrive. CloudTrail, the slowest
	// source, usually delivers within a quarter of an hour.
	late = time.Hour
	// Limits of scheduled rules.
	minSpan = 5 * time.Minute
	maxSpan = 14 * 24 * time.Hour
)

func scheduleFor(r *rules.Rule) (schedule, error) {
	s := schedule{frequency: minSpan, period: late}
	if r.Threshold == nil {
		return s, nil
	}
	w := r.Threshold.Window
	if w > time.Hour {
		s.frequency = time.Hour
	}
	// Whole minutes, so that every span can be written in any format.
	s.period = (w + s.frequency + late).Round(time.Minute)
	if s.period > maxSpan {
		return s, ruleutil.Unsupported("a window of %s with time for late records is more than the 14 days a Sentinel rule can look back", w)
	}
	return s, nil
}

// kqlSpan writes a duration as a KQL timespan literal.
func kqlSpan(d time.Duration) string {
	for _, u := range []struct {
		size time.Duration
		name string
	}{{24 * time.Hour, "d"}, {time.Hour, "h"}, {time.Minute, "m"}} {
		if d >= u.size && d%u.size == 0 {
			return fmt.Sprintf("%d%s", d/u.size, u.name)
		}
	}
	return fmt.Sprintf("%ds", d/time.Second)
}

// isoSpan writes a duration in ISO 8601, which the ARM template needs.
func isoSpan(d time.Duration) string {
	if d%(24*time.Hour) == 0 {
		return fmt.Sprintf("P%dD", d/(24*time.Hour))
	}
	if d%time.Hour == 0 {
		return fmt.Sprintf("PT%dH", d/time.Hour)
	}
	return fmt.Sprintf("PT%dM", d/time.Minute)
}
