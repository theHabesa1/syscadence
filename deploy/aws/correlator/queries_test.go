package main

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The queries cannot run without AWS. This test catches typing mistakes and the
// documented rules: sort and limit come after the last stats command, and every
// function exists.
// https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Stats.html
func TestHuntingQueries(t *testing.T) {
	commands := []string{"fields", "filter", "stats", "sort", "limit"}
	functions := []string{
		"count", "countDistinct", "sum", "min", "max", "values", "latest", "bin", "ispresent", "coalesce", "startsWith",
	}
	call := regexp.MustCompile(`([A-Za-z_]+)\(`)
	quoted := regexp.MustCompile(`"[^"\n]*"|/\^?[^/\n]*/`)
	files, err := filepath.Glob("../logs-insights/*.txt")
	if err != nil || len(files) < 6 {
		t.Fatalf("%d query files, %v", len(files), err)
	}
	for _, name := range files {
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		var lines []string
		for line := range strings.Lines(string(data)) {
			if !strings.HasPrefix(line, "#") {
				lines = append(lines, line)
			}
		}
		if len(lines) == strings.Count(string(data), "\n") {
			t.Errorf("%s does not say what it finds", name)
		}
		// Quoted text and patterns can hold any character.
		query := quoted.ReplaceAllString(strings.Join(lines, ""), `""`)
		if strings.Count(query, "(") != strings.Count(query, ")") || strings.Count(query, "[") != strings.Count(query, "]") || strings.Contains(strings.ReplaceAll(query, `""`, ""), `"`) {
			t.Errorf("%s: brackets or quotes do not match", name)
		}
		for _, m := range call.FindAllStringSubmatch(query, -1) {
			if !slices.Contains(functions, m[1]) {
				t.Errorf("%s: unknown function %s", name, m[1])
			}
		}
		sorted := false
		for part := range strings.SplitSeq(query, "|") {
			command, _, _ := strings.Cut(strings.TrimSpace(part), " ")
			if !slices.Contains(commands, command) {
				t.Errorf("%s: unknown command %q", name, command)
			}
			if command == "stats" && sorted {
				t.Errorf("%s: sort or limit before stats", name)
			}
			sorted = sorted || command == "sort" || command == "limit"
		}
		if !sorted {
			t.Errorf("%s: no sort or limit", name)
		}
	}
}
