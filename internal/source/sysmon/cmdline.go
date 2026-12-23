package sysmon

import (
	"strings"

	"github.com/theHabesa1/syscadence/internal/catalog"
	"github.com/theHabesa1/syscadence/internal/event"
)

const (
	maxArgs     = 512
	maxArgBytes = 64 << 10
)

// splitWindows splits a Windows command line. A Windows process receives one
// string, and each program splits it itself. Nearly all follow the rules that
// Microsoft documents for CommandLineToArgvW and for C programs:
//
//   - the program name ends at a space, or at the closing quote if quoted, and
//     backslashes in it are ordinary characters
//   - 2n backslashes and a quote give n backslashes and start or end a quotation
//   - 2n+1 backslashes and a quote give n backslashes and a quote character
//   - other backslashes are ordinary characters
//   - in a quotation, two quotes give one quote character
//
// cmd.exe is different: all text after /c or /k is one command.
func splitWindows(line string) (argv []string, truncated bool) {
	if len(line) > maxArgBytes {
		line, truncated = clip(line, maxArgBytes), true
	}
	line = strings.TrimLeft(line, " \t")
	if line == "" {
		return nil, truncated
	}
	program, rest := programName(line)
	argv = append(argv, program)
	isCmd := event.BaseName(program) == "cmd"
	for {
		rest = strings.TrimLeft(rest, " \t")
		if rest == "" {
			return argv, truncated
		}
		if len(argv) >= maxArgs {
			return argv, true
		}
		if isCmd && len(rest) >= 2 && rest[0] == '/' && strings.ContainsRune("cCkK", rune(rest[1])) {
			argv = append(argv, rest[:2])
			if text := cmdText(rest[2:]); text != "" {
				argv = append(argv, text)
			}
			return argv, truncated
		}
		var arg string
		arg, rest = nextArg(rest)
		argv = append(argv, arg)
	}
}

func programName(s string) (name, rest string) {
	var b strings.Builder
	quoted := false
	for i := range len(s) {
		switch c := s[i]; {
		case c == '"':
			quoted = !quoted
		case (c == ' ' || c == '\t') && !quoted:
			return b.String(), s[i:]
		default:
			b.WriteByte(c)
		}
	}
	return b.String(), ""
}

func nextArg(s string) (arg, rest string) {
	var b strings.Builder
	quoted := false
	for i := 0; i < len(s); {
		slashes := 0
		for i < len(s) && s[i] == '\\' {
			slashes++
			i++
		}
		if i < len(s) && s[i] == '"' {
			writeSlashes(&b, slashes/2)
			switch {
			case slashes%2 == 1:
				b.WriteByte('"')
			case quoted && i+1 < len(s) && s[i+1] == '"':
				b.WriteByte('"')
				i++
			default:
				quoted = !quoted
			}
			i++
			continue
		}
		writeSlashes(&b, slashes)
		if i == len(s) {
			break
		}
		if !quoted && (s[i] == ' ' || s[i] == '\t') {
			return b.String(), s[i:]
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String(), ""
}

func writeSlashes(b *strings.Builder, n int) {
	for range n {
		b.WriteByte('\\')
	}
}

// cmdText applies the quote rule that "cmd /?" describes: if the text starts with
// a quote, the first and the last quote are removed. The exception is a single
// quoted program name.
func cmdText(s string) string {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, `"`) {
		return s
	}
	last := strings.LastIndexByte(s, '"')
	if last == 0 {
		return s[1:]
	}
	if strings.Count(s, `"`) == 2 && !strings.ContainsAny(s, "&<>()@^|") {
		switch name := strings.ToLower(s[1:last]); {
		case strings.HasSuffix(name, ".exe"), strings.HasSuffix(name, ".com"),
			strings.HasSuffix(name, ".bat"), strings.HasSuffix(name, ".cmd"):
			return s
		}
	}
	return s[1:last] + s[last+1:]
}

// splitLinux splits the command line of Sysmon for Linux, which joins the
// arguments with spaces and does not mark where they began. Text after the -c of
// a shell is kept as one argument.
func splitLinux(cat *catalog.Catalog, line string) (argv []string, truncated bool) {
	if len(line) > maxArgBytes {
		line, truncated = clip(line, maxArgBytes), true
	}
	sawShell, command := false, false
	for line = strings.TrimLeft(line, " "); line != ""; line = strings.TrimLeft(line, " ") {
		if command && line[0] != '-' {
			return append(argv, line), truncated
		}
		if len(argv) >= maxArgs {
			return argv, true
		}
		word, rest, _ := strings.Cut(line, " ")
		argv, line = append(argv, word), rest
		switch {
		case sawShell && isCommandFlag(word):
			command = true
		case !strings.HasPrefix(word, "-"):
			sawShell = sawShell || cat.IsShell(event.BaseName(word))
		}
	}
	return argv, truncated
}

// isCommandFlag recognises -c and combined forms such as -lc.
func isCommandFlag(w string) bool {
	return len(w) >= 2 && len(w) <= 8 && w[0] == '-' && w[1] != '-' && strings.Contains(w, "c")
}

// clip bounds a string that comes from an event.
func clip(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	return strings.ToValidUTF8(s[:limit], "")
}
