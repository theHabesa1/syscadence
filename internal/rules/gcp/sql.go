package gcp

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"github.com/theHabesa1/syscadence/internal/rules"
	"github.com/theHabesa1/syscadence/internal/rules/gcp/ruleutil"
)

// ViewPlaceholder stands for the log view in compiled SQL. Terraform replaces it
// with the linked BigQuery dataset, for example `project.dataset._AllLogs`.
const ViewPlaceholder = "LOG_VIEW"

// sqlFor renders a threshold as SQL for Observability Analytics.
//
// The query has no condition on time: an alert policy sets the period itself
// from its schedule, and Google asks not to add one. Inside that period the
// window slides over the events, so a burst counts wherever it starts.
//
// Counting events looks back with LAG: the window is full when the event
// Count-1 places earlier lies inside it. Counting distinct values uses a sweep:
// a value is present from its event until the same value comes again or the
// window has passed it. Each event adds one at the start of that span and
// removes one at its end, and the running sum is the number of distinct values.
func (s source) sqlFor(match rules.Expr, th *rules.Threshold) (string, error) {
	where, err := s.sqlWhere(match)
	if err != nil {
		return "", err
	}
	names := make([]string, len(th.GroupBy))
	selected := []string{"timestamp AS seen_at"}
	present := make([]string, len(th.GroupBy))
	for i, g := range th.GroupBy {
		names[i] = sqlName(g)
		selected = append(selected, s.asText(g)+" AS "+names[i])
		present[i] = names[i] + " != ''"
	}
	if th.Distinct != "" {
		selected = append(selected, s.asText(th.Distinct)+" AS counted")
		present = append(present, "counted != ''")
	}
	groups := strings.Join(names, ", ")
	head := []string{
		"WITH hits AS (",
		"  SELECT " + strings.Join(selected, ",\n    "),
		"  FROM " + ViewPlaceholder,
		"  WHERE " + strings.Join(where, "\n    AND "),
		"),",
	}
	tail := countSQL(th, groups, strings.Join(present, " AND "))
	if th.Distinct != "" {
		tail = distinctSQL(th, groups, strings.Join(present, " AND "))
	}
	return strings.Join(append(head, tail...), "\n"), nil
}

func countSQL(th *rules.Threshold, groups, present string) []string {
	return []string{
		"looked_back AS (",
		"  SELECT " + groups + ", seen_at,",
		fmt.Sprintf("    LAG(seen_at, %d) OVER (PARTITION BY %s ORDER BY seen_at) AS window_start", th.Count-1, groups),
		"  FROM hits",
		"  WHERE " + present,
		")",
		"SELECT " + groups + ", MIN(window_start) AS first_seen, MAX(seen_at) AS last_seen",
		"FROM looked_back",
		fmt.Sprintf("WHERE TIMESTAMP_DIFF(seen_at, window_start, MICROSECOND) <= %d", th.Window.Microseconds()),
		"GROUP BY " + groups,
	}
}

func distinctSQL(th *rules.Threshold, groups, present string) []string {
	w := th.Window.Microseconds()
	return []string{
		"spans AS (",
		"  SELECT " + groups + ", seen_at,",
		"    LEAD(seen_at) OVER (PARTITION BY " + groups + ", counted ORDER BY seen_at) AS seen_again",
		"  FROM hits",
		"  WHERE " + present,
		"),",
		"edges AS (",
		"  SELECT " + groups + ", seen_at AS moment, 1 AS change FROM spans",
		"  UNION ALL",
		"  SELECT " + groups + ",",
		fmt.Sprintf("    IF(seen_again <= TIMESTAMP_ADD(seen_at, INTERVAL %d MICROSECOND), seen_again, TIMESTAMP_ADD(seen_at, INTERVAL %d MICROSECOND)), -1", w, w+1),
		"  FROM spans",
		"),",
		"counts AS (",
		"  SELECT " + groups + ", moment,",
		"    SUM(change) OVER (PARTITION BY " + groups + " ORDER BY moment, change ROWS UNBOUNDED PRECEDING) AS distinct_values",
		"  FROM edges",
		")",
		"SELECT " + groups + ", MAX(distinct_values) AS distinct_values, MIN(moment) AS first_reached",
		"FROM counts",
		fmt.Sprintf("WHERE distinct_values >= %d", th.Count),
		"GROUP BY " + groups,
	}
}

func sqlName(canonical string) string { return strings.ReplaceAll(canonical, ".", "_") }

// asText never yields NULL, because NULL would make a NOT around it NULL too
// and drop the row.
func (s source) asText(name string) string {
	f := s.fields[name]
	if f.kind != kindText {
		return "IFNULL(CAST(" + f.sql + " AS STRING), '')"
	}
	return "IFNULL(" + f.sql + ", '')"
}

func (s source) sqlWhere(match rules.Expr) ([]string, error) {
	ids := make([]string, len(s.logIDs))
	for i, id := range s.logIDs {
		ids[i] = sqlString(id)
	}
	parts := []string{"log_id IN (" + strings.Join(ids, ", ") + ")"}
	for _, e := range ruleutil.TopLevel(match) {
		p, err := ruleutil.Render(e, ruleutil.Syntax{And: " AND ", Or: " OR ", Not: "NOT ", Leaf: s.sqlLeaf})
		if err != nil {
			return nil, err
		}
		parts = append(parts, p)
	}
	return parts, nil
}

func sqlString(s string) string {
	return "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(s) + "'"
}

func sqlList(vals []string) string {
	out := make([]string, len(vals))
	for i, v := range vals {
		out[i] = sqlString(v)
	}
	return strings.Join(out, ", ")
}

// sqlLeaf renders one comparison that is TRUE or FALSE and never NULL.
func (s source) sqlLeaf(e rules.Expr) (string, error) {
	f, ok := s.fields[e.Field]
	if !ok {
		return "", ruleutil.Unsupported("Cloud Logging has no field for %s", e.Field)
	}
	vals, err := ruleutil.Operands(e)
	if err != nil {
		return "", err
	}
	switch f.kind {
	case kindStatus:
		if e.Op == rules.OpExists {
			return "IFNULL(" + f.sql + ", 0) != 0", nil
		}
		codes, err := ruleutil.StatusCodes(e)
		if err != nil {
			return "", err
		}
		return "IFNULL(" + f.sql + ", 0) IN (" + strings.Trim(strings.ReplaceAll(numbers(codes), " OR ", ", "), "()") + ")", nil
	case kindInt:
		return sqlNumber(f.sql, e, vals)
	}
	x := s.asText(e.Field)
	lower := make([]string, len(vals))
	for i, v := range vals {
		lower[i] = strings.ToLower(v)
	}
	each := func(format string) string {
		parts := make([]string, len(lower))
		for i, v := range lower {
			parts[i] = fmt.Sprintf(format, x, sqlString(v))
		}
		return ruleutil.Group(parts, " OR ")
	}
	switch e.Op {
	case rules.OpExists:
		return x + " != ''", nil
	case rules.OpEq, rules.OpIn:
		return "LOWER(" + x + ") IN (" + sqlList(lower) + ")", nil
	case rules.OpContains, rules.OpContainsAny:
		if len(vals) > 3 {
			quoted := make([]string, len(vals))
			for i, v := range vals {
				quoted[i] = regexp.QuoteMeta(v)
			}
			return "REGEXP_CONTAINS(" + x + ", " + sqlString("(?i)(?:"+strings.Join(quoted, "|")+")") + ")", nil
		}
		return each("STRPOS(LOWER(%s), %s) > 0"), nil
	case rules.OpStartsWith:
		return each("STARTS_WITH(LOWER(%s), %s)"), nil
	case rules.OpEndsWith:
		return each("ENDS_WITH(LOWER(%s), %s)"), nil
	case rules.OpRegex:
		return "REGEXP_CONTAINS(" + x + ", " + sqlString("(?i)"+vals[0]) + ")", nil
	case rules.OpGTE:
		return "IFNULL(SAFE_CAST(" + x + " AS FLOAT64) >= " + vals[0] + ", FALSE)", nil
	case rules.OpLTE:
		return "IFNULL(SAFE_CAST(" + x + " AS FLOAT64) <= " + vals[0] + ", FALSE)", nil
	case rules.OpCIDR:
		return sqlNetworks(x, vals)
	}
	return "", ruleutil.Unsupported("operator %q", e.Op)
}

func sqlNumber(x string, e rules.Expr, vals []string) (string, error) {
	if e.Op == rules.OpExists {
		return x + " IS NOT NULL", nil
	}
	op := map[rules.Op]string{rules.OpGTE: ">=", rules.OpLTE: "<="}[e.Op]
	if op != "" {
		return "IFNULL(" + x + " " + op + " " + vals[0] + ", FALSE)", nil
	}
	if e.Op != rules.OpEq && e.Op != rules.OpIn {
		return "", ruleutil.Unsupported("%s is a number, and %s compares text", e.Field, e.Op)
	}
	for _, v := range vals {
		if !whole(v) {
			return "", ruleutil.Unsupported("%s is a whole number and cannot equal %q", e.Field, v)
		}
	}
	return "IFNULL(" + x + " IN (" + strings.Join(vals, ", ") + "), FALSE)", nil
}

// sqlNetworks compares addresses as bytes. NET.IP_TRUNC fails when the prefix is
// longer than the address, so the length is checked first, inside an IF, which
// unlike AND promises not to evaluate the other branch.
func sqlNetworks(x string, nets []string) (string, error) {
	parts := make([]string, len(nets))
	for i, n := range nets {
		p, err := netip.ParsePrefix(n)
		if err != nil {
			return "", err
		}
		ip := "NET.SAFE_IP_FROM_STRING(" + x + ")"
		parts[i] = fmt.Sprintf("IFNULL(IF(BYTE_LENGTH(%s) = %d, NET.IP_TRUNC(%s, %d) = NET.IP_FROM_STRING(%s), FALSE), FALSE)",
			ip, p.Addr().BitLen()/8, ip, p.Bits(), sqlString(p.Addr().String()))
	}
	return ruleutil.Group(parts, " OR "), nil
}

const (
	minPeriod = 15 * time.Minute
	maxPeriod = 24 * time.Hour
)

// period is how often the SQL runs, which is also how far it looks back. Periods
// do not overlap, so a burst on the edge between two of them is counted in two
// parts. Three windows per period keep that case rare. The policy text says so.
func period(window time.Duration) (time.Duration, error) {
	if window > maxPeriod {
		return 0, ruleutil.Unsupported("a window of %s; a SQL alert policy looks back 24 hours here", window)
	}
	return min(max((3*window).Round(time.Minute), minPeriod), maxPeriod), nil
}
