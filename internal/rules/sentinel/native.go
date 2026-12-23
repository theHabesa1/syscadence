package sentinel

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var (
	agoRE    = regexp.MustCompile(`\bago\(\s*(\d{1,4})\s*([smhd])\s*\)`)
	wordRE   = regexp.MustCompile(`[A-Za-z_][A-Za-z0-9_]*`)
	stageRE  = regexp.MustCompile(`(?m)^\s*\|\s*(?:project|summarize|distinct)\s`)
	stringRE = regexp.MustCompile(`@"[^"]*"|"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'`)
)

// nativeSchedule derives the schedule of a hand-written query from the longest
// ago(...) in it. Runs overlap by half, so that a burst is not cut in two by
// the edge between two runs. Sentinel groups the repeated alerts into one
// incident.
func nativeSchedule(q string) (schedule, error) {
	units := map[string]time.Duration{"s": time.Second, "m": time.Minute, "h": time.Hour, "d": 24 * time.Hour}
	var longest time.Duration
	for _, m := range agoRE.FindAllStringSubmatch(q, -1) {
		n, err := strconv.Atoi(m[1])
		if err != nil {
			return schedule{}, fmt.Errorf("native query: %w", err)
		}
		longest = max(longest, time.Duration(n)*units[m[2]])
	}
	if longest == 0 {
		longest = late
	}
	s := schedule{period: min(max(longest, minSpan), maxSpan).Round(time.Minute)}
	s.frequency = max((s.period / 2).Truncate(time.Minute), minSpan)
	return s, nil
}

// nativeColumns returns a test for the columns a hand-written query ends with.
// An entity mapping that names a missing column makes a deployment fail, so
// only columns that are certain get mapped. After a projection or aggregation
// those are the names written from there on; without one the query still has
// every column of its table.
func nativeColumns(q string) func(string) bool {
	q = stringRE.ReplaceAllString(q, `""`)
	stages := stageRE.FindAllStringIndex(q, -1)
	if len(stages) == 0 {
		return func(string) bool { return true }
	}
	tail := q[stages[len(stages)-1][0]:]
	if first, _, _ := strings.Cut(strings.TrimSpace(tail), "\n|"); strings.Contains(first, ", *)") {
		return func(string) bool { return true } // arg_max(x, *) keeps every column
	}
	words := map[string]bool{}
	for _, w := range wordRE.FindAllString(tail, -1) {
		words[w] = true
	}
	return func(name string) bool { return words[name] }
}
