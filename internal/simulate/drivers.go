package simulate

import (
	"strconv"
	"strings"
	"time"

	"github.com/theHabesa1/syscadence/internal/event"
)

// driver is whoever decides on the next command, with the way the commands are
// started.
type driver struct {
	t     *trace
	tempo tempo
	// launch runs one command and returns when its result is back.
	launch func(at time.Time, j *job) time.Time
	// model opens a connection to the model API. nil means that this host does
	// not see it.
	model func(at time.Time)
	// parallel is the chance that a turn starts the next command as well.
	parallel float64
}

// work runs the jobs one after another with a pause before each.
func (d *driver) work(at time.Time, jobs []job) time.Time {
	w := d.tempo.session(d.t)
	if d.model != nil {
		d.model(at)
	}
	for i := 0; i < len(jobs); i++ {
		// Model clients keep their connection for a while, so not every turn
		// shows a new one.
		if d.model != nil && d.t.chance(0.35) {
			d.model(at.Add(d.t.between(5*time.Millisecond, 60*time.Millisecond)))
		}
		at = at.Add(d.t.pause(w))
		end := d.start(at, jobs[i])
		// Only unrelated commands run together, never a command and its retry.
		for i+1 < len(jobs) && jobs[i+1].line != jobs[i].line && d.t.chance(d.parallel) {
			i++
			if other := d.start(at.Add(d.t.between(20*time.Millisecond, 180*time.Millisecond)), jobs[i]); other.After(end) {
				end = other
			}
		}
		at = end
	}
	return at
}

func (d *driver) start(at time.Time, j job) time.Time {
	if l, err := parseShell(j.text); err == nil {
		j.main = mainProgram(l)
	}
	return d.launch(at, &j)
}

// quote puts a text in single quotes the way agents and people do it.
func quote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'"'"'`) + "'" }

// claudeCode is a running Claude Code process.
type claudeCode struct {
	*proc
	snapshot string
}

// claudeCode starts the agent below parent. The shape of its shells is taken
// from the recordings in testdata/external.
func (t *trace) claudeCode(parent *proc, at time.Time, args ...string) (*claudeCode, time.Time) {
	p, ready := parent.spawn(at, append([]string{"claude"}, args...)...)
	c := &claudeCode{proc: p, snapshot: p.home() + "/.claude/shell-snapshots/snapshot-bash-" + strconv.FormatInt(at.UnixMilli(), 10) + "-" + t.word(6) + ".sh"}
	for i := range 3 {
		c.model(ready.Add(time.Duration(200+i*150) * time.Millisecond))
	}
	return c, ready.Add(2 * time.Second)
}

func (c *claudeCode) model(at time.Time) { c.connect(at, "api.anthropic.com", 443) }

// bash plays one call of the agent's Bash tool.
func (c *claudeCode) bash(at time.Time, j *job) time.Time {
	t := c.t
	sh := c.fork(at)
	// The tool reads the output through pipes even when the agent itself has a
	// terminal.
	sh.setsid().stdio("pipe", "pipe", "pipe")
	sh.tag("CLAUDECODE", "1")
	text := "source " + c.snapshot + ` 2>/dev/null || true && \builtin shopt -u extglob 2>/dev/null || true && eval ` + quote(j.text) + " < /dev/null && pwd -P >| /tmp/claude-" + t.hex(4) + "-cwd"
	ready := t.after(at)
	sh.exec(ready, "/bin/bash", "-c", text)
	mark := len(t.events)
	end, code := sh.runShell(ready, text, false, nil, j)
	if limit := ready.Add(2 * minute); end.After(limit) { // default limit of the tool
		c.signal(limit, sh, 15)
		t.cut(mark, limit, 15)
		sh.killed(t.after(limit.Add(time.Millisecond)), 15)
		return limit.Add(20 * time.Millisecond)
	}
	sh.exit(end, code)
	return end.Add(t.between(2*time.Millisecond, 15*time.Millisecond))
}

// codex is a running Codex CLI, whose sandbox applies Landlock to every shell.
type codex struct{ *proc }

func (t *trace) codex(parent *proc, at time.Time, args ...string) (*codex, time.Time) {
	p, ready := parent.spawn(at, append([]string{"codex"}, args...)...)
	c := &codex{p}
	c.model(ready.Add(300 * time.Millisecond))
	return c, ready.Add(1500 * time.Millisecond)
}

func (c *codex) model(at time.Time) { c.connect(at, "api.openai.com", 443) }

func (c *codex) bash(at time.Time, j *job) time.Time {
	sh := c.fork(at)
	sh.setsid().stdio("null", "pipe", "pipe")
	sh.tag("CODEX_SANDBOX_NETWORK_DISABLED", "1")
	ready := c.t.after(at)
	sh.exec(ready, "codex-linux-sandbox", "--sandbox-policy-cwd", c.Cwd, "--", "bash", "-lc", j.text)
	ready = ready.Add(c.t.between(2*time.Millisecond, 6*time.Millisecond))
	sh.sandbox(ready)
	ready = c.t.after(ready)
	sh.exec(ready, "bash", "-lc", j.text)
	end, code := sh.runShell(ready, j.text, true, nil, j)
	sh.exit(end, code)
	return end.Add(3 * time.Millisecond)
}

func (p *proc) sandbox(at time.Time) {
	p.t.emit(event.Event{Time: at, Kind: event.KindSandbox, Proc: p.brief(), Sandbox: &event.Sandbox{Mechanism: "landlock"}})
}

// readProc plays a walk over /proc. The sensor counts the processes and reports
// at 8 and at every doubling, so a walk in a small container stays invisible.
func (p *proc) readProc(at time.Time, file string, targets int) {
	for n := 8; n <= targets; n *= 2 {
		p.sweep(at.Add(time.Duration(n)*30*time.Microsecond), file, n)
	}
}

// terminal boots a person's interactive shell on a workstation.
func (t *trace) terminal(init *proc, uid uint32, user, cwd string) *proc {
	manager := t.bootWith(init, 9*time.Hour, func(p *proc) { p.as(uid, user) }, "/usr/lib/systemd/systemd", "--user")
	term := t.boot(manager, 5*time.Hour, "/usr/libexec/gnome-terminal-server")
	return t.bootWith(term, 5*time.Hour, func(p *proc) {
		p.TTY, p.Cwd = event.Ptr(true), cwd
		p.stdio("tty", "tty", "tty")
	}, "bash")
}

// login boots a shell that somebody opened over SSH.
func (t *trace) login(init *proc, uid uint32, user, cwd string) *proc {
	daemon := t.boot(init, 40*24*time.Hour, "/usr/sbin/sshd", "-D")
	session := t.boot(daemon, 4*time.Minute, "/usr/lib/openssh/sshd-session", "-R")
	mine := t.bootWith(session, 4*time.Minute, func(p *proc) { p.as(uid, user) }, "/usr/lib/openssh/sshd-session", "-R")
	return t.bootWith(mine, 4*time.Minute, func(p *proc) {
		p.TTY, p.Cwd = event.Ptr(true), cwd
		p.stdio("tty", "tty", "tty")
	}, "-bash")
}

// typed runs a command that somebody entered at a prompt. The interactive shell
// itself starts the programs.
func (p *proc) typed(at time.Time, j *job) time.Time {
	end, _ := p.runShell(at, j.text, false, nil, j)
	return end
}

// sysstat adds the ten-minute accounting job that Debian servers run from cron,
// so that a server is never completely silent around a session.
func (t *trace) sysstat(init *proc, until time.Time) {
	cron := t.boot(init, 40*24*time.Hour, "/usr/sbin/cron", "-f")
	for at := t.start.Truncate(10 * minute).Add(5 * minute); at.Before(until); at = at.Add(10 * minute) {
		if at.Before(t.start) {
			continue
		}
		t.cronJob(cron, at.Add(t.between(100*time.Millisecond, 900*time.Millisecond)), "command -v debian-sa1 > /dev/null && debian-sa1 1 1", &job{})
	}
}

// cronJob plays one entry of a crontab.
func (t *trace) cronJob(cron *proc, at time.Time, text string, j *job) time.Time {
	child := cron.fork(at)
	sh := child.fork(t.after(at))
	sh.setsid().stdio("pipe", "pipe", "pipe")
	ready := t.after(sh.Start)
	sh.exec(ready, "/bin/sh", "-c", text)
	end, code := sh.runShell(ready, text, false, nil, j)
	sh.exit(end, code)
	child.exit(t.after(end), 0)
	return end
}
