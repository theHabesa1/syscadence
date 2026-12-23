package sentinel

import (
	"fmt"
	"slices"
	"strings"

	"github.com/theHabesa1/syscadence/internal/rules"
	"github.com/theHabesa1/syscadence/internal/rules/gcp/ruleutil"
)

// windowed renders a threshold as a true sliding window: a burst counts
// wherever it starts, which fixed bins cannot promise.
//
// Counting events needs one look back: the window is full when the event
// Count-1 places earlier lies inside it.
//
// Counting distinct values uses a sweep. A value is present from its event
// until the same value comes again or the window has passed it, so each event
// adds one at the start of that span and removes one at its end. The running
// sum is the number of distinct values in the window that ends there. A
// self-join gives the same numbers but grows with the square of the events.
func (t table) windowed(th *rules.Threshold, filter []string, s schedule) (string, error) {
	for _, f := range append(slices.Clone(th.GroupBy), th.Distinct) {
		if t.fields[f].kind == kindOS {
			return "", ruleutil.Unsupported("%s has no column for %s, so it cannot be counted or grouped", t.name, f)
		}
	}
	groups := make([]column, len(th.GroupBy))
	for i, f := range th.GroupBy {
		groups[i] = t.output(f)
	}
	names := columnNames(groups)
	by := strings.Join(names, ", ")

	project := []string{"EventTime = " + t.time, "IngestedAt = ingestion_time()"}
	carried := t.carried(th.GroupBy)
	for _, c := range append(slices.Clone(groups), carried...) {
		project = append(project, assign(c))
	}
	if th.Distinct != "" {
		project = append(project, "Value = tostring("+t.output(th.Distinct).expr+")")
	}
	present := make([]string, len(names))
	for i, n := range names {
		present[i] = "isnotempty(" + n + ")"
	}
	if th.Distinct != "" {
		present = append(present, "isnotempty(Value)")
	}

	lines := []string{"let Window = " + kqlSpan(th.Window) + ";", "let Hits = materialize(", "    " + t.name}
	for _, f := range filter {
		lines = append(lines, "    "+f)
	}
	lines = append(lines,
		"    | project "+strings.Join(project, ", "),
		"    | where "+strings.Join(present, " and "),
		");",
		"let Reached = Hits")
	if th.Distinct == "" {
		lines = append(lines, countSteps(th.Count, names)...)
	} else {
		lines = append(lines, distinctSteps(th.Count, names)...)
	}
	return strings.Join(append(lines, reportSteps(th, names, carried, by, s)...), "\n"), nil
}

func countSteps(count int, names []string) []string {
	back := count - 1
	same := compare(names, "==", " and ", func(n string) string { return fmt.Sprintf("prev(%s, %d)", n, back) })
	if back == 0 {
		return []string{"    | distinct " + strings.Join(names, ", ") + ";"}
	}
	return []string{
		"    | sort by " + ascending(append(slices.Clone(names), "EventTime")),
		fmt.Sprintf("    | where %s and EventTime - prev(EventTime, %d) <= Window", same, back),
		"    | distinct " + strings.Join(names, ", ") + ";",
	}
}

func distinctSteps(count int, names []string) []string {
	list := strings.Join(names, ", ")
	next := compare(append(slices.Clone(names), "Value"), "==", " and ", func(n string) string { return "next(" + n + ")" })
	restart := compare(names, "!=", " or ", func(n string) string { return "prev(" + n + ")" })
	return []string{
		"    | sort by " + ascending(append(slices.Clone(names), "Value", "EventTime")),
		"    | extend Again = iff(" + next + ", next(EventTime), datetime(null))",
		"    | extend Gone = iff(isnotnull(Again) and Again <= EventTime + Window, Again, EventTime + Window + 1tick)",
		"    | mv-expand Step = pack_array(1, -1) to typeof(int)",
		"    | project " + list + ", At = iff(Step == 1, EventTime, Gone), Step",
		"    | sort by " + ascending(append(slices.Clone(names), "At", "Step")),
		"    | extend InWindow = row_cumsum(Step, " + restart + ")",
		fmt.Sprintf("    | where InWindow >= %d", count),
		"    | summarize DistinctCount = max(InWindow) by " + list + ";",
	}
}

// reportSteps gives one row per group with what an analyst needs. A group is
// reported again only while new matching records arrive.
func reportSteps(th *rules.Threshold, names []string, carried []column, by string, s schedule) []string {
	sum := []string{"FirstSeen = min(EventTime)", "LastSeen = max(EventTime)", "NewestArrival = max(IngestedAt)", "Events = count()"}
	keys := by
	if th.Distinct != "" {
		sum = append(sum, "Values = make_set(Value, 25)")
		keys += ", DistinctCount"
	}
	if len(carried) > 0 {
		sum = append(sum, "arg_max(EventTime, "+strings.Join(columnNames(carried), ", ")+")")
	}
	return []string{
		"Hits",
		"| join kind=inner Reached on " + strings.Join(names, ", "),
		"| summarize " + strings.Join(sum, ", ") + " by " + keys,
		"| where NewestArrival > ago(" + kqlSpan(s.frequency) + ")",
		"| project-away NewestArrival" + map[bool]string{true: ", EventTime"}[len(carried) > 0],
	}
}

// output is the column a field has in the result of a windowed query. Program
// names lose their suffix there, so nc and nc.exe count as one program.
func (t table) output(field string) column {
	c := t.fields[field]
	if c.kind == kindProgram {
		c.expr = bareName(c.expr)
	}
	return c
}

// carried lists the context columns that are not already part of the group.
func (t table) carried(groupBy []string) []column {
	var out []column
	for _, f := range t.context {
		if !slices.Contains(groupBy, f) {
			out = append(out, t.output(f))
		}
	}
	return out
}

func assign(c column) string {
	if c.computed() {
		return c.name + " = " + c.expr
	}
	return c.name
}

func columnNames(cs []column) []string {
	out := make([]string, len(cs))
	for i, c := range cs {
		out[i] = c.name
	}
	return out
}

func ascending(names []string) string { return strings.Join(names, " asc, ") + " asc" }

func compare(names []string, op, join string, other func(string) string) string {
	parts := make([]string, len(names))
	for i, n := range names {
		parts[i] = n + " " + op + " " + other(n)
	}
	return strings.Join(parts, join)
}
