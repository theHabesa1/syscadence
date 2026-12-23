package auditd

import (
	"strconv"
	"strings"
)

const (
	maxArgs     = 512
	maxArgBytes = 64 << 10
)

// arguments collects the argv of one execve. A long argument is split into
// a2[0], a2[1] and so on, and the list can continue in further EXECVE records.
type arguments struct {
	argc  int
	parts [][]byte
	seen  []bool
	bytes int
	cut   bool
}

// add reads one EXECVE record.
//
//	argc=3 a0="bash" a1="-c" a2=6964202D756E
//	argc=3 a0="bash" a1="-c" a2_len=9000 a2[0]=6563 a2[1]=686F
func (a *arguments) add(body string) {
	eachField(body, func(key, value string) {
		if key == "argc" {
			if n, err := strconv.Atoi(value); err == nil && n >= 0 {
				a.argc = n
			}
			return
		}
		index, ok := argIndex(key)
		if !ok {
			return // a2_len and anything unknown
		}
		if index >= maxArgs {
			a.cut = true
			return
		}
		for len(a.parts) <= index {
			a.parts = append(a.parts, nil)
			a.seen = append(a.seen, false)
		}
		s := text(value)
		if room := maxArgBytes - a.bytes; len(s) > room {
			s, a.cut = clip(s, room), true
		}
		a.bytes += len(s)
		a.parts[index] = append(a.parts[index], s...)
		a.seen[index] = true
	})
}

// argIndex reads the 2 out of "a2" and "a2[7]". Parts arrive in order, so the
// number of the part is not needed.
func argIndex(key string) (int, bool) {
	digits, ok := strings.CutPrefix(key, "a")
	if !ok {
		return 0, false
	}
	if base, part, split := strings.Cut(digits, "["); split {
		if !isDigits(strings.TrimSuffix(part, "]")) {
			return 0, false
		}
		digits = base
	}
	if !isDigits(digits) || len(digits) > 7 {
		return 0, false
	}
	n, err := strconv.Atoi(digits)
	return n, err == nil
}

// list returns argv. A lost argument stays as an empty string so that the ones
// after it keep their place.
func (a *arguments) list() (argv []string, truncated bool) {
	truncated = a.cut || a.argc > len(a.parts)
	for i := range a.parts {
		argv = append(argv, string(a.parts[i]))
		truncated = truncated || !a.seen[i]
	}
	return argv, truncated
}

// fromProctitle splits a PROCTITLE value. It is a fallback: the kernel cuts it at
// 128 bytes, and a process can change it.
func fromProctitle(value string) (argv []string, truncated bool) {
	s := text(value)
	if s == "" {
		return nil, false
	}
	truncated = len(s) >= 127
	argv = strings.Split(strings.TrimRight(s, "\x00"), "\x00")
	if len(argv) > maxArgs {
		argv, truncated = argv[:maxArgs], true
	}
	return argv, truncated
}
