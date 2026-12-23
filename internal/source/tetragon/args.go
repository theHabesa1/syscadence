package tetragon

import (
	"strings"

	"github.com/theHabesa1/syscadence/internal/catalog"
	"github.com/theHabesa1/syscadence/internal/event"
)

const (
	maxArgs     = 512
	maxArgBytes = 64 << 10
)

// splitArguments turns the flat "arguments" string of a Tetragon process back
// into an argument list.
//
// Tetragon v1.8.0 (pkg/sensors/exec/exec_linux.go, resolveArgs) joins the
// arguments with one space. It puts double quotes around an argument that
// contains a space, writes "" for an empty one, and does not escape quotes that
// were already there. The original list can therefore not always be recovered:
//
//	bash -c 'echo "a b" c'   is exported as   -c "echo "a b" c"
//
// Two rules resolve this. After the -c of a shell, the closing quote is the
// first one at which the text in between is complete shell code. Everywhere
// else it is the first one with an even number of quotes in between. If no quote
// qualifies, the rest of the string is one argument, because losing the border
// after the command text costs less than cutting the command text in half.
//
// What stays ambiguous: an argument whose own quotes are unbalanced, and one
// that holds a quote next to a space. Tests document both.
func splitArguments(cat *catalog.Catalog, binary, s string) (argv []string, truncated bool) {
	if len(s) > maxArgBytes {
		s, truncated = strings.ToValidUTF8(s[:maxArgBytes], ""), true
	}
	argv = make([]string, 0, 4)
	argv = append(argv, binary)
	sawShell := cat.IsShell(binary)
	command := false // the next plain word is the text of "sh -c"
	for i := 0; i < len(s); {
		if s[i] == ' ' {
			i++
			continue
		}
		if len(argv) >= maxArgs {
			return argv, true
		}
		word, next := nextWord(s, i, command)
		argv = append(argv, word)
		i = next
		switch {
		case sawShell && isCommandFlag(word):
			command = true
		case !strings.HasPrefix(word, "-"):
			command = false
			sawShell = sawShell || cat.IsShell(event.BaseName(word))
		}
	}
	return argv, truncated
}

// nextWord returns the argument that starts at i and the index after it.
func nextWord(s string, i int, shellText bool) (string, int) {
	if s[i] == '"' {
		if end, ok := closingQuote(s, i+1, shellText); ok {
			return s[i+1 : end], end + 1
		}
	}
	if n := strings.IndexByte(s[i:], ' '); n >= 0 {
		return s[i : i+n], i + n
	}
	return s[i:], len(s)
}

// isCommandFlag recognises -c and combined forms such as -lc.
func isCommandFlag(w string) bool {
	if len(w) < 2 || len(w) > 8 || w[0] != '-' || w[1] == '-' {
		return false
	}
	for _, r := range w[1:] {
		if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') {
			return false
		}
	}
	return strings.Contains(w, "c")
}

// closingQuote finds the quote that Tetragon added at the end of the argument
// whose text starts at from. ok is false when the quote before from belongs to
// the argument itself: Tetragon only adds quotes to arguments with a space.
func closingQuote(s string, from int, shellText bool) (end int, ok bool) {
	var quote byte // the quote we are inside of, 0 for none
	first, last := -1, -1
	for i := from; i < len(s); i++ {
		c := s[i]
		if c == '"' && (i+1 == len(s) || s[i+1] == ' ') {
			if first < 0 {
				first = i
			}
			last = i
			// A quote after a space opens a string, it does not end one.
			if quote == 0 && (i == from || s[i-1] != ' ') {
				return i, i == from || strings.IndexByte(s[from:i], ' ') >= 0
			}
		}
		switch {
		case c == '\\' && shellText && quote != '\'':
			i++
		case c == '"' && quote != '\'':
			quote ^= '"'
		case c == '\'' && shellText && quote != '"':
			quote ^= '\''
		}
	}
	switch {
	case shellText && last >= 0:
		return last, true
	case first >= 0:
		return first, strings.IndexByte(s[from:first], ' ') >= 0
	}
	// No closing quote at all: the string was cut.
	return len(s), strings.IndexByte(s[from:], ' ') >= 0
}
