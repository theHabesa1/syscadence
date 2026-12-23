package tetragon

import (
	"slices"
	"strings"
	"testing"

	"github.com/theHabesa1/syscadence/internal/catalog"
)

// flatten joins arguments the way Tetragon v1.8.0 does.
func flatten(args []string) string {
	var b strings.Builder
	for _, a := range args {
		if b.Len() > 0 {
			b.WriteByte(' ')
		}
		if a == "" || strings.Contains(a, " ") {
			a = `"` + a + `"`
		}
		b.WriteString(a)
	}
	return b.String()
}

func TestSplitArgumentsRoundTrip(t *testing.T) {
	const tag = `trap "" HUP; read -r adj 2>/dev/null </proc/self/oom_score_adj && echo $((adj + 1)) 2>/dev/null >/proc/self/oom_score_adj; exec sh -c "$0"`
	tests := map[string][]string{
		"plain":                  {"/usr/bin/nmap", "-sV", "-p", "1-1000", "192.0.2.10"},
		"no arguments":           {"/usr/bin/id"},
		"empty argument":         {"/usr/bin/printf", "%s", "", "x"},
		"header and body":        {"/usr/bin/curl", "-H", "X-Test: 1", "-d", `{"a": 1, "b": "c d"}`, "https://example.com/"},
		"one word command":       {"/bin/sh", "-c", "id"},
		"command with spaces":    {"/bin/sh", "-c", "id; uname -a"},
		"command with quotes":    {"/bin/bash", "-c", `echo "a b" c | grep "x y" > out.txt`},
		"command ends quoted":    {"/bin/bash", "-c", `grep -r "pass word"`},
		"string opens a space":   {"/bin/bash", "-c", `echo " a" "b"`},
		"single quotes":          {"/bin/bash", "-c", `awk '{print "a" $1}' /etc/hosts`},
		"command, then $0":       {"/bin/sh", "-c", tag, "nmap -sV 192.0.2.10"},
		"wrapper before shell":   {"/usr/bin/timeout", "120", "bash", "-c", `echo "=== a ===" ; ls -la`},
		"nested substitution":    {"/bin/bash", "-lc", `echo "$(echo "x y")" && true`},
		"interpreter":            {"/usr/bin/python3", "-c", `import os; print("a b")`},
		"apostrophe outside -c":  {"/usr/bin/git", "commit", "-m", "don't do this", "--quiet"},
		"literal quotes":         {"/usr/bin/find", ".", "-name", `"a"`, "-print"},
		"newline in the command": {"/bin/sh", "-c", "cd /tmp\nls -l"},
	}
	for name, argv := range tests {
		t.Run(name, func(t *testing.T) {
			got, truncated := splitArguments(catalog.Default(), argv[0], flatten(argv[1:]))
			if !slices.Equal(got, argv) {
				t.Errorf("got  %q\nwant %q", got, argv)
			}
			if truncated {
				t.Error("reported as truncated")
			}
		})
	}
}

// These cannot be recovered. The test pins what happens instead, so that a
// change of the rules is noticed.
func TestSplitArgumentsAmbiguous(t *testing.T) {
	tests := map[string]struct{ argv, want []string }{
		"unbalanced shell text keeps everything after -c": {
			argv: []string{"/bin/sh", "-c", `echo it's "x y`, "a b"},
			want: []string{"/bin/sh", "-c", `echo it's "x y" "a b`},
		},
		"unbalanced quote in a plain argument": {
			argv: []string{"/usr/bin/echo", `6" pipe`, "x"},
			want: []string{"/usr/bin/echo", `"6"`, `pipe"`, "x"},
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			got, _ := splitArguments(catalog.Default(), tt.argv[0], flatten(tt.argv[1:]))
			if !slices.Equal(got, tt.want) {
				t.Errorf("got  %q\nwant %q", got, tt.want)
			}
		})
	}
}

func TestSplitArgumentsBounds(t *testing.T) {
	cat := catalog.Default()
	if got, cut := splitArguments(cat, "x", strings.Repeat("a ", 5000)); len(got) != maxArgs || !cut {
		t.Errorf("many arguments: got %d, truncated %v", len(got), cut)
	}
	got, cut := splitArguments(cat, "/bin/sh", `-c "`+strings.Repeat("é ", maxArgBytes)+`"`)
	if len(got) != 3 || len(got[2]) > maxArgBytes || !cut {
		t.Errorf("long argument: got %d arguments, truncated %v", len(got), cut)
	}
	// A cut string has no closing quote.
	got, _ = splitArguments(cat, "/bin/sh", `-c "echo one two`)
	if !slices.Equal(got, []string{"/bin/sh", "-c", "echo one two"}) {
		t.Errorf("cut argument: got %q", got)
	}
}
