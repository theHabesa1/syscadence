package simulate

import (
	"strconv"
	"strings"
	"time"

	"github.com/theHabesa1/syscadence/internal/event"
)

// runShellProgram plays "bash -c text", "bash -lc text" and "bash file".
func (p *proc) runShellProgram(at time.Time, name string, args []string, j *job) (time.Time, int) {
	oneShot := false
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		if args[0] == "-n" { // only checks the syntax
			return p.t.after(at).Add(2 * time.Millisecond), 0
		}
		oneShot = oneShot || strings.HasSuffix(args[0], "c")
		args = args[1:]
	}
	if len(args) == 0 {
		return at, 0
	}
	if oneShot {
		vars := map[string]string{}
		for i, a := range args[1:] {
			vars[strconv.Itoa(i)] = a
		}
		return p.runShell(at, args[0], name != "sh" && name != "dash", vars, j)
	}
	p.open(at.Add(100*time.Microsecond), args[0], false)
	text, ok := p.t.files[args[0]]
	if !ok {
		text, ok = p.t.files[p.abs(args[0])]
	}
	if !ok {
		return p.t.after(at), 127
	}
	return p.runShell(at, text, false, nil, &job{})
}

// passOn plays programs that replace themselves with their arguments.
func (p *proc) passOn(at time.Time, name string, args []string, j *job) (time.Time, int) {
	for len(args) > 0 && (strings.HasPrefix(args[0], "-") || name == "env" && strings.Contains(args[0], "=")) {
		if k, v, ok := strings.Cut(args[0], "="); ok {
			p.markerFromEnv(k, v)
		}
		takesValue := args[0] == "-n" || args[0] == "-c"
		args = args[1:]
		if takesValue && len(args) > 0 {
			args = args[1:]
		}
	}
	if len(args) == 0 {
		return p.t.after(at), 0
	}
	if name == "setsid" {
		p.setsid()
	}
	at = p.t.after(at)
	p.exec(at, interpreted(args)...)
	return p.runProgram(at, j)
}

// runTimeout plays timeout(1), which keeps running as the parent of its command.
func (p *proc) runTimeout(at time.Time, args []string, j *job) (time.Time, int) {
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		if args[0] == "-k" || args[0] == "-s" {
			args = args[1:]
		}
		args = args[1:]
	}
	limit, err := time.ParseDuration(strings.TrimSuffix(args[0], "s") + "s")
	if err != nil {
		limit = time.Minute
	}
	mark := len(p.t.events)
	child := p.fork(p.t.after(at))
	ready := p.t.after(child.Start)
	child.exec(ready, interpreted(args[1:])...)
	end, code := child.runProgram(ready, j)
	if deadline := at.Add(limit); end.After(deadline) {
		p.signal(deadline, child, 15)
		p.t.cut(mark, deadline, 15)
		return p.t.after(deadline.Add(time.Millisecond)), 124
	}
	child.exit(end, code)
	return p.t.after(end), code
}

// cut ends every process that was started since mark and still runs at the
// deadline, and drops what they would have done later.
func (t *trace) cut(mark int, deadline time.Time, signal int) {
	alive := map[uint32]*event.Process{}
	var order []uint32
	kept := t.events[:mark]
	for _, e := range t.events[mark:] {
		if e.Time.After(deadline) {
			continue
		}
		kept = append(kept, e)
		switch e.Kind {
		case event.KindFork:
			order = append(order, e.Proc.PID)
			alive[e.Proc.PID] = e.Proc
		case event.KindExec:
			if alive[e.Proc.PID] != nil {
				alive[e.Proc.PID] = e.Proc
			}
		case event.KindExit:
			delete(alive, e.Proc.PID)
		}
	}
	t.events = kept
	for _, pid := range order {
		p := alive[pid]
		if p == nil {
			continue
		}
		c := *p
		c.Argv, c.Cwd, c.User, c.Stdio, c.EnvTags = nil, "", "", nil, nil
		if c.Container != nil {
			c.Container = &event.Container{ID: c.Container.ID}
		}
		t.emit(event.Event{Time: t.after(deadline), Kind: event.KindExit, Proc: &c, Exit: &event.Exit{Signal: signal}})
	}
}

// runSudo plays sudo without a password prompt.
func (p *proc) runSudo(at time.Time, args []string, j *job) (time.Time, int) {
	p.EUID = event.Ptr(uint32(0))
	p.open(at.Add(3*time.Millisecond), "/etc/sudoers", false)
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		args = args[1:]
	}
	if len(args) == 0 {
		return at.Add(8 * time.Millisecond), 0
	}
	child := p.fork(at.Add(p.t.between(6*time.Millisecond, 15*time.Millisecond))).as(0, "root")
	ready := p.t.after(child.Start)
	child.exec(ready, interpreted(args)...)
	end, code := child.runProgram(ready, j)
	child.exit(end, code)
	return p.t.after(end), code
}

// runXargs starts the command once per prepared item, or once.
func (p *proc) runXargs(at time.Time, args []string, j *job) (time.Time, int) {
	replace, single := "", false
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		switch {
		case strings.HasPrefix(args[0], "-I"):
			replace, single = strings.TrimPrefix(args[0], "-I"), true
			if replace == "" && len(args) > 1 {
				replace, args = args[1], args[1:]
			}
		case strings.HasPrefix(args[0], "-n"):
			single = true
			if args[0] == "-n" && len(args) > 1 {
				args = args[1:]
			}
		}
		args = args[1:]
	}
	if len(args) == 0 {
		return at, 0
	}
	items := strings.Fields(p.t.answers["xargs"])
	if !single {
		items = []string{strings.Join(items, " ")}
	}
	code := 0
	for _, item := range items {
		argv := append([]string(nil), args...)
		if replace != "" {
			for i := range argv {
				argv[i] = strings.ReplaceAll(argv[i], replace, item)
			}
		} else {
			argv = append(argv, strings.Fields(item)...)
		}
		child := p.fork(at)
		ready := p.t.after(at)
		child.exec(ready, interpreted(argv)...)
		var c int
		if at, c = child.runProgram(ready, j); c != 0 {
			code = 123
		}
		child.exit(at, c)
	}
	return p.t.after(at), code
}

// markerFromEnv keeps the few variables that a sensor may report.
func (p *proc) markerFromEnv(name, value string) {
	if envTag(name) {
		p.tag(name, value)
	}
}
