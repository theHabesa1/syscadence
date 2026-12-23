package simulate

import (
	"path"
	"strconv"
	"strings"
	"time"
)

// job is one command as its author wrote it, with what the generator has to know
// about the outcome. Everything else follows from the text.
type job struct {
	text string
	// code and dur belong to the main program: the one that usually runs
	// longest. A pipeline can hide its exit code, as in a real shell.
	code int
	dur  time.Duration
	// keep is the chance that the command is part of a session; zero means it
	// always is.
	keep float64

	main string
	used bool
	line int // the attempt it belongs to, set by plan
}

// run and its variants keep the command lists of the scenarios readable.
func run(text string) job                      { return job{text: text} }
func fails(code int, text string) job          { return job{text: text, code: code} }
func takes(dur time.Duration, text string) job { return job{text: text, dur: dur} }
func maybe(p float64, j job) job               { j.keep = p; return j }

// program is the behaviour of a program: it reports when it ended and how.
type program func(p *proc, at time.Time, j *job) (end time.Time, code int)

// shellRun interprets a command text inside one shell process.
type shellRun struct {
	sh   *proc
	now  time.Time
	vars map[string]string
	job  *job
	code int
	// handOver is set for "bash -c": bash runs the last simple command in its
	// own process instead of a child. dash and script files do not.
	handOver bool
	left     bool // the shell has exited or handed over its process
}

// runShell executes text in the shell sh, which must already run. The caller
// ends the process.
func (sh *proc) runShell(at time.Time, text string, handOver bool, vars map[string]string, j *job) (time.Time, int) {
	l, err := parseShell(text)
	if err != nil {
		panic("simulate: " + err.Error()) // a mistake in a scenario; the tests run them all
	}
	if j.main == "" {
		j.main = mainProgram(l)
	}
	if vars == nil {
		vars = map[string]string{}
	}
	x := &shellRun{sh: sh, now: at.Add(sh.t.between(400*time.Microsecond, 2*time.Millisecond)), vars: vars, job: j, handOver: handOver}
	x.list(l, true)
	return x.now, x.code
}

// mainProgram picks the program that normally takes longest.
func mainProgram(l list) string {
	best, name := time.Duration(-1), ""
	var walk func(list)
	walk = func(l list) {
		for _, st := range l {
			for _, c := range st.pipe {
				if c.loop != nil {
					walk(c.loop.body)
				}
				if c.cond != nil {
					walk(c.cond.then)
				}
				walk(c.group)
				for _, w := range c.words {
					if len(w) != 1 || w[0].isSub {
						continue
					}
					n := path.Base(w[0].text)
					if d, known := typical[n]; known && d.median > best {
						best, name = d.median, n
					}
				}
			}
		}
	}
	walk(l)
	return name
}

func (x *shellRun) list(l list, tail bool) {
	for i, st := range l {
		if x.left {
			return
		}
		if st.when == "&&" && x.code != 0 || st.when == "||" && x.code == 0 {
			continue
		}
		x.statement(st, tail && i == len(l)-1)
	}
}

func (x *shellRun) statement(st statement, tail bool) {
	if len(st.pipe) > 1 {
		x.pipeline(st)
		return
	}
	c := st.pipe[0]
	start := x.now
	switch {
	case c.loop != nil:
		x.create(x.sh, c, x.now)
		x.loop(c.loop, x.kinds(c, x.sh.Stdio))
	case c.cond != nil:
		x.list(c.cond.test, false)
		if x.code == 0 {
			x.list(c.cond.then, false)
		} else {
			x.list(c.cond.other, false)
		}
	case c.group != nil:
		x.runGroup(c)
	default:
		x.simple(c, tail && !st.background, x.sh.Stdio)
	}
	if st.background && !x.left {
		x.now, x.code = x.sh.t.after(start), 0
	}
}

func (x *shellRun) runGroup(c command) {
	x.create(x.sh, c, x.now)
	if !c.forked {
		before := x.sh.Stdio
		x.sh.Stdio = x.kinds(c, before)
		x.list(c.group, false)
		x.sh.Stdio = before
		return
	}
	child := x.sh.fork(x.now)
	child.Stdio = x.kinds(c, x.sh.Stdio)
	sub := &shellRun{sh: child, now: x.sh.t.after(x.now), vars: x.vars, job: x.job}
	sub.list(c.group, true)
	child.exit(sub.now, sub.code)
	x.now, x.code = sub.now, sub.code
}

func (x *shellRun) loop(l *loop, stdio []string) {
	before := x.sh.Stdio
	x.sh.Stdio = stdio
	for _, item := range l.items {
		for _, v := range strings.Fields(x.expand(item)) {
			x.vars[l.name] = v
			x.list(l.body, false)
		}
	}
	x.sh.Stdio = before
}

// kinds applies the redirections of a command to the stdio it would inherit.
func (x *shellRun) kinds(c command, stdio []string) []string {
	k := append([]string(nil), stdio...)
	if c.in != "" {
		k[0] = c.in
	}
	if c.out != "" && c.out != "err" {
		k[1] = c.out
	}
	switch {
	case c.err == "out":
		k[2] = k[1]
	case c.err != "":
		k[2] = c.err
	}
	if c.out == "err" {
		k[1] = k[2]
	}
	return k
}

// simple runs one command that is not part of a pipeline.
func (x *shellRun) simple(c command, tail bool, stdio []string) {
	argv := x.words(c)
	stdio = x.kinds(c, stdio)
	if len(argv) == 0 || builtin(argv[0]) {
		x.create(x.sh, c, x.now)
		before := x.sh.Stdio
		x.sh.Stdio = stdio
		x.builtin(argv)
		if !x.left {
			x.sh.Stdio = before
		}
		return
	}
	handOver := argv[0] == "exec"
	if handOver {
		argv = argv[1:]
	}
	if t := x.sh.t; t.missing[path.Base(argv[0])] {
		// The child finds out that there is nothing to execute.
		child := x.sh.fork(x.now)
		x.now = t.after(x.now)
		child.exit(x.now, 127)
		x.code = 127
		return
	}
	if handOver || tail && x.handOver {
		x.create(x.sh, c, x.now)
		x.now = x.sh.t.after(x.now)
		x.sh.Stdio = stdio
		x.sh.exec(x.now, interpreted(argv)...)
		x.now, x.code = x.sh.runProgram(x.now, x.job)
		x.left = true
		return
	}
	child := x.sh.fork(x.now)
	x.create(child, c, x.now)
	child.Stdio = stdio
	ready := x.sh.t.after(x.now)
	child.exec(ready, interpreted(argv)...)
	x.now, x.code = child.runProgram(ready, x.job)
	child.exit(x.now, x.code)
}

// pipeline starts all stages together. A stage ends after the one before it.
func (x *shellRun) pipeline(st statement) {
	t := x.sh.t
	at, last := x.now, x.now
	for i, c := range st.pipe {
		stdio := append([]string(nil), x.sh.Stdio...)
		if i > 0 {
			stdio[0] = "pipe"
		}
		if i < len(st.pipe)-1 {
			stdio[1] = "pipe"
		}
		at = at.Add(t.between(60*time.Microsecond, 200*time.Microsecond))
		child := x.sh.fork(at)
		// Each stage is a subshell; a simple command replaces it.
		sub := &shellRun{sh: child, now: at, vars: x.vars, job: x.job}
		child.Stdio = stdio
		argv := x.stageWords(c)
		if len(argv) > 0 && path.Base(argv[0]) == "xargs" {
			sub.now = last // it has nothing to start before the input arrives
		}
		switch {
		case len(argv) == 0 || builtin(argv[0]):
			sub.statement(statement{pipe: []command{c}}, false)
		case t.missing[path.Base(argv[0])]:
			sub.now, sub.code = t.after(at), 127
		default:
			sub.create(child, c, at)
			child.Stdio = x.kinds(c, stdio)
			sub.now = t.after(sub.now)
			child.exec(sub.now, interpreted(argv)...)
			sub.now, sub.code = child.runProgram(sub.now, x.job)
		}
		if end := last.Add(t.between(100*time.Microsecond, 900*time.Microsecond)); i > 0 && sub.now.Before(end) {
			sub.now = end
		}
		child.exit(sub.now, sub.code)
		last, x.code = sub.now, sub.code
	}
	x.now = last
}

func (x *shellRun) stageWords(c command) []string {
	if c.loop != nil || c.cond != nil || c.group != nil {
		return nil
	}
	return x.words(c)
}

// create reports the files that redirections open for writing. The shell opens
// them in the child, before the program starts.
func (x *shellRun) create(p *proc, c command, at time.Time) {
	for _, w := range c.writes {
		p.open(at.Add(20*time.Microsecond), x.expand(w), true)
	}
}

func (x *shellRun) words(c command) []string {
	for _, a := range c.assigns {
		x.vars[a.name] = x.expand(a.value)
	}
	var argv []string
	for _, w := range c.words {
		if s := x.expand(w); s != "" || len(w) == 1 && w[0].literal {
			argv = append(argv, s)
		}
	}
	for len(argv) > 0 && (argv[0] == "!" || argv[0] == "time" || argv[0] == "command" && len(argv) > 1 && !strings.HasPrefix(argv[1], "-")) {
		argv = argv[1:]
	}
	return argv
}

func (x *shellRun) expand(w word) string {
	var b strings.Builder
	for i, s := range w {
		if i == 0 && !s.literal && !s.isSub && strings.HasPrefix(s.text, "~") {
			s.text = x.sh.home() + s.text[1:]
		}
		switch {
		case s.isSub:
			b.WriteString(x.substitute(s))
		case s.literal:
			b.WriteString(s.text)
		default:
			b.WriteString(expandVars(s.text, x.vars))
		}
	}
	return b.String()
}

// expandVars replaces $name and ${name} when the name is known.
func expandVars(s string, vars map[string]string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		if s[i] != '$' {
			b.WriteByte(s[i])
			i++
			continue
		}
		braces := strings.HasPrefix(s[i:], "${")
		start := i + 1
		if braces {
			start++
		}
		end := start
		for end < len(s) && (s[end] == '_' || s[end] >= '0' && s[end] <= '9' || s[end] >= 'A' && s[end] <= 'Z' || s[end] >= 'a' && s[end] <= 'z') {
			end++
		}
		v, known := vars[s[start:end]]
		if braces && end < len(s) && s[end] == '}' {
			end++
		}
		if known {
			b.WriteString(v)
		} else {
			b.WriteString(s[i:max(end, i+1)])
		}
		i = max(end, i+1)
	}
	return b.String()
}

// substitute runs $( ... ) in a subshell and returns the prepared answer.
func (x *shellRun) substitute(s segment) string {
	child := x.sh.fork(x.now)
	child.Stdio = append([]string{x.sh.Stdio[0], "pipe"}, x.sh.Stdio[2:]...)
	sub := &shellRun{sh: child, now: x.sh.t.after(x.now), vars: x.vars, job: x.job}
	sub.list(s.sub, true)
	child.exit(sub.now, sub.code)
	x.now = sub.now
	return x.sh.t.answers[s.text]
}

func builtin(name string) bool {
	switch name {
	case "builtin", "unalias", "echo", "printf", "cd", "export", "set", "unset", "read", "test", "[", "[[", "true", "false", ":", "exit",
		"trap", "umask", "command", "source", ".", "shopt", "eval", "alias", "ulimit", "wait", "pwd", "type", "history", "hash", "jobs", "return":
		return true
	}
	return false
}

func (x *shellRun) builtin(argv []string) {
	x.now = x.now.Add(x.sh.t.between(20*time.Microsecond, 200*time.Microsecond))
	x.code = 0
	if len(argv) == 0 {
		return
	}
	switch argv[0] {
	case "cd":
		if len(argv) > 1 {
			x.sh.Cwd = x.sh.abs(argv[1])
		}
	case "exit", "return":
		if len(argv) > 1 {
			x.code, _ = strconv.Atoi(argv[1])
		}
		x.left = true
	case "false":
		x.code = 1
	case "command", "type":
		if len(argv) > 2 && x.sh.t.missing[argv[2]] {
			x.code = 1
		}
	case "source", ".":
		if len(argv) > 1 {
			x.sh.open(x.now, argv[1], false)
			x.inline(x.sh.t.files[argv[1]])
		}
	case "eval":
		x.inline(strings.Join(argv[1:], " "))
	}
}

// inline runs more text in the same shell.
func (x *shellRun) inline(text string) {
	if text == "" {
		return
	}
	l, err := parseShell(text)
	if err != nil {
		panic("simulate: " + err.Error())
	}
	x.list(l, false)
}
