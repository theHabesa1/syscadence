package falco

import (
	"strconv"
	"strings"

	"github.com/theHabesa1/syscadence/internal/event"
)

const (
	// indexedArgs is how many single arguments the exec rule prints as
	// proc.args[0] to proc.args[11].
	indexedArgs = 12
	maxArgs     = 512
	// falcoArgLimit is where Falco cuts the arguments of a process.
	falcoArgLimit = 4096
)

// argv returns the argument list.
//
// proc.args joins the arguments with spaces and keeps no borders. proc.args[N]
// gives one argument, and an empty string past the end, so proc.cmdnargs tells
// how many there are. Arguments after the twelfth are cut out of the joined form,
// where an argument with a space falls apart. The text of "sh -c" is always
// among the first.
func (d *decoder) argv(f fields) (argv []string, truncated bool) {
	joined := f.text("proc.args")
	truncated = len(joined) >= falcoArgLimit-1
	count, ok := f.integer("proc.cmdnargs")
	if _, indexed := f["proc.args[0]"]; !ok || count < 0 || !indexed {
		return d.splitJoined(f.text("proc.cmdline")), truncated
	}
	name := f.text("proc.exe")
	if name == "" {
		name = f.text("proc.name")
	}
	argv = append(make([]string, 0, min(count, indexedArgs)+1), name)
	for i := range min(count, indexedArgs) {
		argv = append(argv, f.text("proc.args["+strconv.FormatInt(i, 10)+"]"))
	}
	if count > indexedArgs {
		rest, found := strings.CutPrefix(joined, strings.Join(argv[1:], " ")+" ")
		if !found {
			return argv, true
		}
		tail := strings.Fields(rest)
		if len(argv)+len(tail) > maxArgs {
			tail, truncated = tail[:maxArgs-len(argv)], true
		}
		argv = append(argv, tail...)
	}
	return argv, truncated
}

// splitJoined splits a command line that lost its quotes. Everything after the
// -c of a shell becomes one argument, because that text is one command. A $0
// that followed the text ends up inside it.
func (d *decoder) splitJoined(line string) []string {
	var argv []string
	sawShell, command := false, false
	for line = strings.TrimLeft(line, " "); line != ""; line = strings.TrimLeft(line, " ") {
		if len(argv) >= maxArgs || command && line[0] != '-' {
			return append(argv, line)
		}
		word, rest, _ := strings.Cut(line, " ")
		argv, line = append(argv, word), rest
		switch {
		case sawShell && isCommandFlag(word):
			command = true
		case !strings.HasPrefix(word, "-"):
			sawShell = sawShell || d.cat.IsShell(event.BaseName(word))
		}
	}
	return argv
}

// isCommandFlag recognises -c and combined forms such as -lc.
func isCommandFlag(w string) bool {
	if len(w) < 2 || len(w) > 8 || w[0] != '-' || w[1] == '-' {
		return false
	}
	return strings.Contains(w, "c")
}

// modeBits are the names Falco gives to the parts of a mode (driver/flags_table.c).
var modeBits = map[string]uint32{
	"S_ISUID": 0o4000, "S_ISGID": 0o2000, "S_ISVTX": 0o1000,
	"S_IRUSR": 0o400, "S_IWUSR": 0o200, "S_IXUSR": 0o100,
	"S_IRGRP": 0o40, "S_IWGRP": 0o20, "S_IXGRP": 0o10,
	"S_IROTH": 0o4, "S_IWOTH": 0o2, "S_IXOTH": 0o1,
}

// parseMode reads "S_IXOTH|S_IROTH|...|S_ISUID", or an octal number when Falco
// had no name for the value.
func parseMode(s string) (uint32, bool) {
	if s == "" {
		return 0, false
	}
	if v, err := strconv.ParseUint(s, 8, 32); err == nil {
		return uint32(v) & 0o7777, true
	}
	var mode uint32
	for name := range strings.SplitSeq(s, "|") {
		bit, ok := modeBits[name]
		if !ok {
			return 0, false
		}
		mode |= bit
	}
	return mode, true
}

// signalNumber accepts the name or the number of a signal.
func signalNumber(s string) int {
	if n, ok := signals[s]; ok {
		return n
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 || n > 64 {
		return 0
	}
	return n
}

var signals = map[string]int{
	"SIGHUP": 1, "SIGINT": 2, "SIGQUIT": 3, "SIGILL": 4, "SIGTRAP": 5, "SIGABRT": 6, "SIGBUS": 7,
	"SIGFPE": 8, "SIGKILL": 9, "SIGUSR1": 10, "SIGSEGV": 11, "SIGUSR2": 12, "SIGPIPE": 13,
	"SIGALRM": 14, "SIGTERM": 15, "SIGSTKFLT": 16, "SIGCHLD": 17, "SIGCONT": 18, "SIGSTOP": 19,
	"SIGTSTP": 20, "SIGTTIN": 21, "SIGTTOU": 22, "SIGURG": 23, "SIGXCPU": 24, "SIGXFSZ": 25,
	"SIGVTALRM": 26, "SIGPROF": 27, "SIGWINCH": 28, "SIGIO": 29, "SIGPWR": 30, "SIGSYS": 31,
}
