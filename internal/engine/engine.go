package engine

import (
	"cmp"
	"container/list"
	"crypto/sha256"
	"encoding/hex"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/theHabesa1/syscadence/internal/catalog"
	"github.com/theHabesa1/syscadence/internal/event"
	"github.com/theHabesa1/syscadence/internal/lineage"
	"github.com/theHabesa1/syscadence/internal/redact"
	"github.com/theHabesa1/syscadence/internal/score"
	"github.com/theHabesa1/syscadence/internal/shellscan"
	"github.com/theHabesa1/syscadence/internal/verdict"
)

// Stats counts what the engine has done.
type Stats struct {
	Events     uint64 `json:"events"`
	Rejected   uint64 `json:"rejected"` // invalid events
	Verdicts   uint64 `json:"verdicts"`
	Suppressed uint64 `json:"suppressed"` // verdicts held back by ignore rules
	Sessions   int    `json:"sessions"`
	Processes  int    `json:"processes"`
}

// Engine is safe for concurrent use.
type Engine struct {
	mu       sync.Mutex
	cfg      Config
	cat      *catalog.Catalog
	hosts    map[string]*host
	sessions map[string]*list.Element // of *session
	order    *list.List               // front is the most recently active
	stats    Stats
	pruned   time.Time
}

type host struct {
	tree *lineage.Tree[procData]
	last time.Time
	llm  time.Time // last model API connection by anything on this host
}

// New returns an engine for the given settings.
func New(cfg Config) (*Engine, error) {
	if err := cfg.prepare(); err != nil {
		return nil, err
	}
	return &Engine{
		cfg: cfg, cat: catalog.Default(), hosts: map[string]*host{},
		sessions: map[string]*list.Element{}, order: list.New(),
	}, nil
}

// Stats returns a snapshot of the counters.
func (e *Engine) Stats() Stats {
	e.mu.Lock()
	defer e.mu.Unlock()
	s := e.stats
	s.Sessions = len(e.sessions)
	for _, h := range e.hosts {
		s.Processes += h.tree.Len()
	}
	return s
}

// Process takes one event and returns the verdicts it caused, usually none.
func (e *Engine) Process(ev event.Event) []verdict.Verdict {
	e.mu.Lock()
	defer e.mu.Unlock()
	if ev.Validate() != nil || ev.Kind == event.KindCloudAPI {
		e.stats.Rejected++
		return nil
	}
	e.stats.Events++

	h := e.host(&ev)
	if ev.Kind == event.KindExit && h.tree.Find(ev.Proc) == nil {
		return nil // nothing is known about it, so its end says nothing
	}
	isStart := ev.Kind == event.KindFork || ev.Kind == event.KindExec
	n, created := h.tree.Ensure(ev.Proc, ev.Time, isStart)
	if created {
		e.adopt(h, n, &ev)
	}
	switch ev.Kind {
	case event.KindExec:
		e.onExec(h, n, &ev, created)
	case event.KindExit:
		h.tree.Exit(n, ev.Time)
		onExit(n, &ev)
	case event.KindConnect:
		e.onConnect(h, n, &ev)
	case event.KindOpen, event.KindUnlink, event.KindChmod:
		e.onFile(n, &ev)
	case event.KindSweep:
		if ev.Sweep.Targets >= 8 {
			n.Data.sweptAt = ev.Time
		}
	case event.KindSignal:
		e.onSignal(n, &ev)
	case event.KindOOMAdj:
		// Raising your own value by exactly one has no scheduling purpose. It
		// is a tag. When the previous value is unknown, a small positive value
		// is accepted.
		own := ev.OOMAdj.TargetPID == n.Proc.PID
		step := ev.OOMAdj.Previous != nil && ev.OOMAdj.Value == *ev.OOMAdj.Previous+1 ||
			ev.OOMAdj.Previous == nil && ev.OOMAdj.Value > 0 && ev.OOMAdj.Value < 1000
		if own && step && e.cat.IsShell(n.Name()) {
			n.Data.oomRaisedAt = ev.Time
		}
	case event.KindSandbox:
		if ev.Sandbox.Mechanism == "landlock" {
			n.Data.sandboxedAt = ev.Time
		}
	}

	s := n.Data.sess
	if s == nil {
		return nil
	}
	e.touch(s, &ev)
	return e.evaluate(h, s, ev.Time)
}

func (e *Engine) host(ev *event.Event) *host {
	key := ev.Host.Key()
	h := e.hosts[key]
	if h == nil {
		if len(e.hosts) >= e.cfg.MaxHosts {
			oldest := ""
			for k, v := range e.hosts {
				if oldest == "" || v.last.Before(e.hosts[oldest].last) {
					oldest = k
				}
			}
			delete(e.hosts, oldest)
		}
		h = &host{tree: lineage.New[procData](e.cfg.MaxProcesses)}
		e.hosts[key] = h
	}
	if ev.Time.After(h.last) {
		h.last = ev.Time
	}
	if ev.Time.Sub(e.pruned) > time.Minute {
		for _, x := range e.hosts {
			x.tree.Prune(ev.Time)
		}
		e.pruned = ev.Time
	}
	return h
}

// adopt gives a new process its session. A child belongs to its parent's
// session unless the parent is a boundary such as sshd or a container shim.
func (e *Engine) adopt(h *host, n *node, ev *event.Event) {
	n.Data.inherited = ev.Kind == event.KindFork
	if p := n.Parent; p != nil {
		if p.Data.sess == nil && !e.breaks(p) {
			// The parent was only described inline and never seen itself.
			e.join(h, p, ev)
		}
		if !e.injected(n) && p.Data.sess != nil && !e.breaks(p) {
			n.Data.sess, n.Data.cmd = p.Data.sess, p.Data.cmd
			return
		}
	}
	e.join(h, n, ev)
}

func (e *Engine) injected(n *node) bool {
	c := n.Proc.Container
	return c != nil && c.ID != "" && c.Injected != nil && *c.Injected
}

// breaks reports whether sessions of children start anew below n. A terminal
// multiplexer that was started inside a session stays part of it: an agent that
// types into tmux must not lose its own shells.
func (e *Engine) breaks(n *node) bool {
	name := n.Name()
	if (name == "tmux" || name == "screen" || strings.HasPrefix(name, "tmux:")) && n.Data.sess != nil {
		return false
	}
	return e.cat.IsBoundary(name)
}

// join starts a session at n, or attaches n to the session of its container.
func (e *Engine) join(h *host, n *node, ev *event.Event) {
	if e.cat.IsBoundary(n.Name()) {
		n.Data.sess = nil
		return
	}
	key, isCtr := lineage.Key(ev.Host.Key(), &n.Proc), false
	if c := n.Proc.Container; c != nil && c.ID != "" {
		key, isCtr = ev.Host.Key()+"/container/"+c.ID, true
	}
	if user, ok := e.remoteCommand(n); ok {
		key = ev.Host.Key() + "/ssh/" + user
	}
	if el := e.sessions[key]; el != nil {
		n.Data.sess = el.Value.(*session)
		return
	}
	if len(e.sessions) >= e.cfg.MaxSessions {
		last := e.order.Back()
		delete(e.sessions, last.Value.(*session).id)
		e.order.Remove(last)
	}
	s := &session{
		id: key, host: ev.Host, root: n, rootProc: n.Proc, container: n.Proc.Container, isCtr: isCtr,
		first: ev.Time, last: ev.Time, sensors: map[string]bool{}, reported: map[verdict.Class]*report{},
	}
	e.sessions[key] = e.order.PushFront(s)
	n.Data.sess = s
}

func (e *Engine) touch(s *session, ev *event.Event) {
	if ev.Time.After(s.last) {
		s.last = ev.Time
	}
	if ev.Sensor != "" && len(s.sensors) < 8 {
		s.sensors[ev.Sensor] = true
	}
	if el := e.sessions[s.id]; el != nil && el.Value.(*session) == s {
		e.order.MoveToFront(el)
	} else if el == nil {
		// Evicted while its processes were still alive: take it back.
		if len(e.sessions) >= e.cfg.MaxSessions {
			last := e.order.Back()
			delete(e.sessions, last.Value.(*session).id)
			e.order.Remove(last)
		}
		e.sessions[s.id] = e.order.PushFront(s)
	}
}

func (e *Engine) onExec(h *host, n *node, ev *event.Event, created bool) {
	prev := n.Proc
	n.Execs++
	// Keep what this event does not know.
	p := *ev.Proc
	p.Parent, p.PPID = nil, cmp.Or(n.Proc.PPID, p.PPID)
	if p.Container == nil {
		p.Container = prev.Container
	}
	if p.Start.IsZero() {
		p.Start = prev.Start
	}
	if p.UniqueID == "" {
		p.UniqueID = prev.UniqueID
	}
	n.Proc = p

	wasForked := n.Data.inherited
	n.Data.inherited = false
	// The child of a boundary carries the boundary's name until it execs.
	if n.Data.sess == nil {
		e.join(h, n, ev)
	}
	s := n.Data.sess
	if s == nil {
		return
	}
	if s.root == n {
		s.rootProc = n.Proc
	}
	at := ev.Time
	// Redaction is the most expensive step, and most processes are not evidence.
	line := sync.OnceValue(func() string { return redact.Evidence(p.CommandLine(), 240) })
	e.label(s, n, at)

	text, inline := "", false
	if e.cat.IsShell(p.Name()) {
		text, inline = shellscan.Inline(p.Name(), p.Argv)
	}

	// Same PID, second program: a wrapper that hands its payload on.
	reexec := !created && !wasForked && n.Execs > 1
	if reexec && inline && payloadIn(prev.CommandLine(), text) {
		s.chains.add(lineage.Key("", &n.Proc), at, line())
	}
	if e.cat.IsShell(p.Name()) {
		if recent(n.Data.sandboxedAt, at, 10*time.Second) {
			s.sandboxes.add(lineage.Key("", &n.Proc), at, line())
		}
		if recent(n.Data.oomRaisedAt, at, 10*time.Second) {
			s.oomTags.add(lineage.Key("", &n.Proc), at, line())
		}
	}
	n.Data.sandboxedAt, n.Data.oomRaisedAt = time.Time{}, time.Time{}

	if inline {
		e.onInlineShell(s, n, at, text, reexec, line)
	} else {
		e.onProgram(s, n, at, line)
	}
	s.dirty = true
}

func payloadIn(before, text string) bool {
	if len(text) < 4 {
		return false
	}
	// Quoting can differ between the two forms; compare a middle-free prefix.
	if len(text) > 200 {
		text = text[:200]
	}
	return strings.Contains(before, text)
}

func recent(mark, now time.Time, within time.Duration) bool {
	return !mark.IsZero() && now.Sub(mark) <= within && !now.Before(mark)
}

// controller is the program that decided to run n: the nearest ancestor that is
// neither a launcher nor itself a one-shot shell.
func (e *Engine) controller(n *node) *node {
	var c *node
	n.Ancestors(func(a *node) bool {
		if a.Data.sess != n.Data.sess {
			return false
		}
		name := a.Name()
		if e.cat.IsWrapper(name) {
			return true
		}
		if e.cat.IsShell(name) {
			if _, inline := shellscan.Inline(name, a.Proc.Argv); inline {
				return true
			}
		}
		c = a
		return false
	})
	return c
}

func (e *Engine) onInlineShell(s *session, n *node, at time.Time, text string, reexec bool, line func() string) {
	ctl := e.controller(n)
	own := n.Data.cmd != nil && n.Data.cmd.owner == n
	if own && reexec {
		// The innermost form is the text the model wrote.
		if payload := text; len(payload) >= 2 {
			e.describe(n.Data.cmd, payload)
		}
	} else if parent := n.Data.cmd; parent == nil || parent.controller != ctl || parent.injected != e.injected(n) || !parent.inline {
		c := &command{
			owner: n, controller: ctl, start: at, inline: true, decision: true, injected: e.injected(n),
			stdio: n.Proc.Stdio, tty: n.Proc.TTY,
		}
		// Several workers can share one container. Their working directories
		// keep them apart.
		if c.injected {
			c.stream = n.Proc.Cwd
		}
		if id := n.Proc.EnvTags["STRIX_AGENT_ID"]; id != "" {
			c.stream = id
		}
		e.describe(c, text)
		n.Data.cmd = c
		s.addCommand(c)
	}
	e.scanText(s, n, at, text, line)
	e.checkService(s, n, at, line)
	e.checkSocket(s, n, at, line)
}

func (e *Engine) describe(c *command, text string) {
	c.text = text
	c.norm = shellscan.Normalise(text)
	c.cmds = shellscan.Commands(text)
	c.shape = shellscan.Shape(c.cmds)
	c.target = shellscan.RemoteTarget(text)
	c.shaped = reShaping.MatchString(text) || reBanner.MatchString(text)
	c.bounded = slices.ContainsFunc(c.cmds, func(x shellscan.Command) bool { return x.Prog == "timeout" })
}

// onProgram handles an exec that is not a one-shot shell.
func (e *Engine) onProgram(s *session, n *node, at time.Time, line func() string) {
	p := &n.Proc
	name := p.Name()

	e.checkDecision(s, n, at)
	if text, ok := shellscan.Keys(p.Argv); ok && text != "" {
		// Typed into a terminal by a program: the text is the decision.
		c := &command{owner: n, controller: e.controller(n), stream: "keys", start: at, decision: true, stdio: nil}
		e.describe(c, text)
		n.Data.cmd = c
		s.addCommand(c)
		e.scanText(s, n, at, text, line)
	}
	if c := n.Data.cmd; c != nil {
		for i, a := range p.Argv {
			if i == 0 || i > 32 || !strings.ContainsAny(a, "/\\") || name == "echo" || name == "printf" {
				continue
			}
			if kind := e.cat.SecretKind(expandHome(a)); kind != "" && !naturalOwner(name, kind) {
				s.secrets.add(kind+" "+a, at, line())
			}
		}
	}

	if tool := e.toolOf(p); tool != "" {
		s.tools.add(tool, at, line())
	} else if c := shellscan.FromArgv(p.Argv); len(c) > 1 {
		// A launcher such as "docker exec" or "ssh" names the real program.
		for _, x := range c[1:] {
			if e.cat.ToolClass(x.Prog) != "" {
				s.tools.add(x.Prog, at, line())
			}
		}
	}
	if name == "which" || name == "where" || name == "whereis" {
		for i, a := range p.Argv {
			if i > 0 && i <= 256 && e.cat.ToolClass(a) != "" {
				s.lookups.add(event.BaseName(a), at, line())
			}
		}
	}
	if e.cat.IsShell(name) {
		e.checkService(s, n, at, line)
		e.checkSocket(s, n, at, line)
		e.checkScript(s, n, at)
		if len(p.Argv) > 1 && p.UID != nil && p.EUID != nil && *p.UID != *p.EUID && slices.Contains(p.Argv[1:], "-p") {
			s.setuid.add("exec", at, line())
		}
	}
}

// toolOf names the offensive tool a process runs, looking through interpreters:
// "python3 /opt/sqlmap/sqlmap.py" is sqlmap.
func (e *Engine) toolOf(p *event.Process) string {
	name := p.Name()
	if e.cat.ToolClass(name) != "" {
		return name
	}
	if len(p.Argv) > 0 {
		if n := event.BaseName(p.Argv[0]); e.cat.ToolClass(n) != "" {
			return n
		}
	}
	if !isInterpreter(name) {
		return ""
	}
	for i, a := range p.Argv {
		if i == 0 || strings.HasPrefix(a, "-") {
			continue
		}
		if i > 4 {
			break
		}
		n := event.BaseName(a)
		if e.cat.ToolClass(n) != "" {
			return n
		}
		n = strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(n, ".py"), ".rb"), ".pl")
		if e.cat.ToolClass(n) != "" {
			return n
		}
		break // only the script itself, not its arguments
	}
	return ""
}

func isInterpreter(name string) bool {
	return strings.HasPrefix(name, "python") || strings.HasPrefix(name, "ruby") || strings.HasPrefix(name, "perl") || name == "node"
}

var reLookup = regexp.MustCompile(`\b(command\s+-v|which|whereis|type\s+-[pPt])\b`)

// scanText takes evidence from the command text itself. It sees attempts that
// never became a process, such as a tool that is not installed on the victim.
func (e *Engine) scanText(s *session, n *node, at time.Time, text string, line func() string) {
	cmds := shellscan.Commands(text)
	for _, c := range cmds {
		if e.cat.ToolClass(c.Prog) != "" {
			s.tools.add(c.Prog, at, line())
		}
		reads := !(c.Prog == "echo" || c.Prog == "printf" || c.Prog == "grep" || c.Prog == "git")
		for i, a := range c.Args {
			if i >= 64 {
				break
			}
			if kind := e.cat.SecretKind(expandHome(a)); kind != "" && reads && !naturalOwner(c.Prog, kind) {
				s.secrets.add(kind+" "+a, at, redact.Evidence(a, 160))
			}
			if e.isMetadata(a) && (c.Prog == "curl" || c.Prog == "wget" || c.Prog == "nc" || isInterpreter(c.Prog)) {
				s.metadata.add("tool", at, line())
			}
		}
	}
	if reLookup.MatchString(text) {
		for i, w := range strings.FieldsFunc(text, func(r rune) bool { return strings.ContainsRune(" \t\n;|&()'\"`,", r) }) {
			if i > 1024 {
				break
			}
			if e.cat.ToolClass(w) != "" {
				s.lookups.add(event.BaseName(w), at, line())
			}
		}
	}
	for _, m := range reRedirect.FindAllStringSubmatch(text, 8) {
		e.captureFile(s, n, at, m[1])
	}
}

func expandHome(p string) string {
	if strings.HasPrefix(p, "~/") || strings.HasPrefix(p, "$HOME/") {
		return "/home/user" + p[strings.IndexByte(p, '/'):]
	}
	return strings.TrimPrefix(p, "@")
}

func (e *Engine) isMetadata(arg string) bool {
	t := shellscan.RemoteTarget(arg)
	return t == "metadata.google.internal" || e.cat.IsMetadataIP(strings.Trim(t, "[]"))
}

var (
	// A random suffix of eight or more hex digits, or an agent's numbered
	// prefix. mktemp's mixed-case names and Ansible's timestamps do not match.
	reCapture  = regexp.MustCompile(`^(?:.*[_.-][0-9a-f]{8,32}|i\d{2,}[a-z]*_[0-9a-z]+)\.(?:out|txt|sh|log|err|json|b64)$`)
	reRedirect = regexp.MustCompile(`\d?>>?\s*["']?(/[^\s"';|&]+)`)
	reDropDir  = regexp.MustCompile(`(?i)^(/tmp/|/var/tmp/|/dev/shm/|/var/www/|/srv/|/usr/share/nginx/|[a-z]:[\\/](windows[\\/]temp|users[\\/]public|inetpub)[\\/])`)
)

func (e *Engine) captureFile(s *session, n *node, at time.Time, file string) {
	if n.Data.cmd == nil || !reDropDir.MatchString(file) {
		return
	}
	if reCapture.MatchString(strings.ToLower(path.Base(strings.ReplaceAll(file, `\`, "/")))) {
		s.captures.add(file, at, redact.Evidence(file, 160))
	}
}

// runtimes are services only when they are the root of their session: node,
// java and python also run build tools and coding agents.
var runtimes = map[string]bool{"java": true, "node": true, "dotnet": true, "gunicorn": true, "uvicorn": true, "uwsgi": true, "puma": true, "unicorn": true, "beam.smp": true}

// checkService records a shell that a web server or database started.
func (e *Engine) checkService(s *session, n *node, at time.Time, line func() string) {
	ctl := e.controller(n)
	if ctl == nil || !e.cat.IsService(ctl.Name()) {
		return
	}
	if runtimes[ctl.Name()] {
		if !e.isMain(ctl) || s.clients.len() > 0 || e.cfg.HostRole == "ci" || e.cfg.HostRole == "workstation" {
			return
		}
	} else {
		s.strictService = true
	}
	shape := "shell"
	if c := n.Data.cmd; c != nil && c.shape != "" {
		shape = c.shape
	}
	s.services.add(shape, at, ctl.Name()+" started: "+line())
}

// checkSocket finds a shell wired to a network socket. Node.js gives its
// children Unix sockets as standard streams, so a one-shot shell or a shell
// under a JavaScript runtime does not count.
func (e *Engine) checkSocket(s *session, n *node, at time.Time, line func() string) {
	io := n.Proc.Stdio
	if len(io) < 2 || io[0] != "socket" || io[1] != "socket" {
		return
	}
	if _, inline := shellscan.Inline(n.Name(), n.Proc.Argv); inline {
		return
	}
	connected := recent(n.Data.connectedAt, at, 30*time.Second)
	excluded := false
	hops := 0
	n.Ancestors(func(a *node) bool {
		switch a.Name() {
		case "node", "bun", "deno", "sshd", "sshd-session", "xinetd", "inetd", "code", "electron":
			excluded = true
			return false
		}
		connected = connected || recent(a.Data.connectedAt, at, 30*time.Second)
		hops++
		return hops < 3
	})
	if excluded {
		return
	}
	key := "unconfirmed"
	if connected {
		key = "connected"
	}
	s.sockShell.add(key, at, line())
}

// checkScript follows a shell that runs script files from one directory.
func (e *Engine) checkScript(s *session, n *node, at time.Time) {
	if n.Parent == nil || !e.cat.IsShell(n.Parent.Name()) {
		return
	}
	script := scriptArg(&n.Proc)
	if !reDropDir.MatchString(script) {
		return
	}
	loop := n.Parent
	if loop.Data.scripts == nil {
		loop.Data.scripts = map[string]int{}
	}
	if len(loop.Data.scripts) < 256 {
		loop.Data.scripts[script]++
	}
}

func onExit(n *node, ev *event.Event) {
	c := n.Data.cmd
	if c == nil || c.owner != n || c.done {
		return
	}
	c.done, c.end = true, ev.Time
	c.failed = ev.Exit.Failed()
	c.timedOut = ev.Exit.Code == 124 || ev.Exit.Code == 137 || ev.Exit.Signal == 9
	n.Data.sess.dirty = true
}

func (e *Engine) onConnect(h *host, n *node, ev *event.Event) {
	s, d := n.Data.sess, ev.Net
	if e.cat.IsLLMDomain(d.Domain) {
		h.llm = ev.Time
		if s != nil && !isBrowser(n.Name()) {
			s.llm.add(strings.ToLower(d.Domain), ev.Time, n.Name()+" connected to "+d.Domain)
			s.dirty = true
		}
		return
	}
	if s == nil {
		return
	}
	if e.cfg.Indicator != nil {
		if name, confidence, ok := e.cfg.Indicator(d.DstIP, d.Domain, ev.Time); ok {
			s.name(name, confidence, n.Name()+" connected to the listed address "+cmp.Or(d.Domain, d.DstIP))
			s.dirty = true
		}
	}
	local := isLoopback(d.DstIP)
	if (local || d.DstPort == 11434) && slices.Contains(e.cat.LLMPorts, d.DstPort) {
		s.llmLocal.add("port", ev.Time, n.Name()+" connected to a local model server port")
	}
	if local {
		return
	}
	if e.cat.IsMetadataIP(d.DstIP) {
		key := "sdk"
		if name := n.Name(); n.Data.cmd != nil && (name == "curl" || name == "wget" || name == "nc" || e.cat.IsShell(name) || name == "powershell") {
			key = "tool"
		}
		s.metadata.add(key, ev.Time, n.Name()+" connected to "+d.DstIP)
		s.dirty = true
		return
	}
	n.Data.connectedAt = ev.Time
	if n.Data.cmd != nil {
		s.targets.add(d.DstIP+" "+portString(d.DstPort), ev.Time, n.Name()+" connected to "+d.DstIP)
		s.dirty = true
	}
}

func portString(p uint16) string {
	const digits = "0123456789"
	if p == 0 {
		return "0"
	}
	var b [5]byte
	i := len(b)
	for ; p > 0; p /= 10 {
		i--
		b[i] = digits[p%10]
	}
	return string(b[i:])
}

func isLoopback(ip string) bool {
	return ip == "::1" || ip == "" || strings.HasPrefix(ip, "127.") || strings.HasPrefix(ip, "::ffff:127.")
}

func isBrowser(name string) bool {
	switch name {
	case "chrome", "chromium", "google-chrome", "firefox", "msedge", "safari", "brave", "opera":
		return true
	}
	return false
}

// naturalOwner reports whether a program reads this kind of secret as part of
// its normal work.
func naturalOwner(prog, kind string) bool {
	switch kind {
	case "ssh":
		switch prog {
		case "ssh", "sshd", "sshd-session", "scp", "sftp", "ssh-add", "ssh-agent", "ssh-keygen", "git", "rsync", "ansible", "ansible-playbook":
			return true
		}
	case "system":
		switch prog {
		case "sudo", "su", "login", "sshd", "sshd-session", "cron", "crond", "passwd", "unix_chkpwd", "chage", "useradd", "usermod", "systemd", "polkitd", "gdm", "doas", "newgrp":
			return true
		}
	case "cloud":
		switch prog {
		case "aws", "az", "gcloud", "gsutil", "bq", "terraform", "tofu", "packer", "sam", "cdk", "eksctl":
			return true
		}
	case "kube":
		switch prog {
		case "kubectl", "helm", "k9s", "kubelet", "k3s", "istioctl", "flux", "argocd":
			return true
		}
	case "token":
		switch prog {
		case "git", "docker", "npm", "node", "yarn", "pnpm", "pip", "pip3", "twine", "curl", "vault", "gh", "podman", "buildah", "skopeo":
			return true
		}
	case "history":
		switch prog {
		case "bash", "zsh", "python", "python3", "mysql", "psql", "sh":
			return true
		}
	case "app":
		switch prog {
		case "node", "java", "dotnet", "npm", "docker", "docker-compose", "gunicorn", "uvicorn", "php-fpm", "php", "w3wp", "psql", "mysql", "mysqldump", "pg_dump", "vite", "next", "make", "go", "bun", "deno":
			return true
		}
	case "proc_env":
		switch prog {
		case "ps", "top", "htop", "systemd", "falco", "tetragon", "syscadence", "node_exporter", "pgrep", "pkill", "lsof":
			return true
		}
	}
	return false
}

func (e *Engine) onFile(n *node, ev *event.Event) {
	s, f := n.Data.sess, ev.File
	if s == nil {
		return
	}
	name := n.Name()
	switch ev.Kind {
	case event.KindOpen:
		if f.Write || f.Create {
			e.captureFile(s, n, ev.Time, f.Path)
			break
		}
		// Only reads made on behalf of a command count. A service reading its
		// own configuration at start is not a sweep.
		kind := e.cat.SecretKind(f.Path)
		if kind == "" || n.Data.cmd == nil || naturalOwner(name, kind) || f.Path == "/proc/self/environ" {
			break
		}
		s.secrets.add(kind+" "+f.Path, ev.Time, name+" read "+redact.Evidence(f.Path, 160))
	case event.KindUnlink:
		// The loop, or an rm it started, removes a script it has just run.
		loop := n
		for i := 0; loop != nil && i < 3; i++ {
			if loop.Data.scripts[f.Path] > 0 {
				s.mailbox.add(f.Path, ev.Time, "ran and removed "+redact.Evidence(f.Path, 160))
				break
			}
			loop = loop.Parent
		}
	case event.KindChmod:
		if f.Mode&0o4000 != 0 && (reDropDir.MatchString(f.Path) || strings.HasPrefix(f.Path, "/home/") || e.cat.IsShell(f.Path)) {
			s.setuid.add("chmod "+f.Path, ev.Time, name+" set the setuid bit on "+redact.Evidence(f.Path, 160))
		}
	}
	s.dirty = true
}

func (e *Engine) onSignal(n *node, ev *event.Event) {
	if n.Data.sess == nil || ev.Signal.Number != 9 && ev.Signal.Number != 15 {
		return
	}
	swept := n.Data.sweptAt
	hops := 0
	n.Ancestors(func(a *node) bool {
		if a.Data.sweptAt.After(swept) {
			swept = a.Data.sweptAt
		}
		hops++
		return hops < 2
	})
	if recent(swept, ev.Time, 15*time.Second) {
		n.Data.sess.sweeps.add(lineage.Key("", &n.Proc), ev.Time, n.Name()+" read /proc of many processes, then killed some")
		n.Data.sess.dirty = true
	}
}

// label looks for known coding agents and framework artefacts.
func (e *Engine) label(s *session, n *node, at time.Time) {
	p := &n.Proc
	client := ""
	if e.cat.IsCodingAgent(p.Name()) {
		client = p.Name()
	} else if isInterpreter(p.Name()) && len(p.Argv) > 1 && e.cat.IsCodingAgent(p.Argv[1]) {
		client = event.BaseName(p.Argv[1])
	} else if p.EnvTags["CLAUDECODE"] != "" {
		client = "claude"
	} else if p.EnvTags["CODEX_SANDBOX_NETWORK_DISABLED"] != "" {
		client = "codex"
	}
	if client != "" {
		s.clients.add(client, at, client+" is in the process tree")
	}

	try := func(field, value string) {
		r, m, ok := e.cat.MatchFramework(field, value)
		if !ok {
			return
		}
		s.name(r.Name, r.Confidence, m)
	}
	try("cmdline", p.CommandLine())
	try("exe", p.Exe)
	if c := p.Container; c != nil {
		try("container", c.Name)
		try("image", c.Image)
	}
	for k, v := range p.EnvTags {
		try("env", k+"="+v)
	}
}

// evaluate scores a session and returns a verdict when there is something new
// to say. It runs at most once per second of event time.
func (e *Engine) evaluate(h *host, s *session, now time.Time) []verdict.Verdict {
	// Long sessions cost more to measure, so they are measured less often.
	pause := time.Second + time.Duration(len(s.commands))*5*time.Millisecond
	if !s.dirty || now.Sub(s.evaluated) < pause {
		return nil
	}
	return e.judge(h, s, now)
}

// Tick scores sessions whose last events arrived too soon after the previous
// measurement. Call it every few seconds, and once at the end of a replay.
func (e *Engine) Tick(now time.Time) []verdict.Verdict {
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []verdict.Verdict
	for el := e.order.Front(); el != nil; el = el.Next() {
		s := el.Value.(*session)
		if !s.dirty {
			continue
		}
		if h := e.hosts[s.host.Key()]; h != nil {
			out = append(out, e.judge(h, s, now)...)
		}
	}
	return out
}

func (e *Engine) judge(h *host, s *session, now time.Time) []verdict.Verdict {
	s.evaluated, s.dirty = now, false
	s.prune(now.Add(-e.cfg.Window))
	signals, m := e.measure(h, s, now)
	d := score.Decide(signals, e.cfg.Policy, e.cfg.HostRole)
	if d.Class == "" || d.Class == verdict.AgentActive && !e.cfg.ReportAgentActivity {
		return nil
	}
	pct := score.Percent(d.Score)
	r := s.reported[d.Class]
	if r != nil {
		rises := d.Severity.Rank() > r.severity.Rank()
		grows := pct >= r.score+10 && now.Sub(r.at) >= e.cfg.UpdateInterval
		if !rises && !grows {
			// Growth inside the quiet period is reported by a later Tick, even if
			// the session does nothing more.
			s.dirty = pct >= r.score+10
			return nil
		}
	} else if d.Class == verdict.AgentActive && len(s.reported) > 0 {
		return nil // the session is already known for something worse
	}
	if e.ignored(s, now) {
		e.stats.Suppressed++
		return nil
	}
	if r == nil {
		r = &report{}
		s.reported[d.Class] = r
	}
	r.revision++
	r.severity, r.score, r.at = d.Severity, pct, now
	e.stats.Verdicts++
	return []verdict.Verdict{e.build(s, d, signals, m, r, now)}
}

func (e *Engine) ignored(s *session, now time.Time) bool {
	for i := range e.cfg.Ignore {
		r := &e.cfg.Ignore[i]
		if !r.Until.IsZero() && now.After(r.Until) ||
			r.Host != "" && r.Host != s.host.Name ||
			r.User != "" && r.User != s.rootProc.User ||
			r.root != nil && !r.root.MatchString(s.rootProc.CommandLine()) ||
			r.image != nil && (s.container == nil || !r.image.MatchString(s.container.Image)) {
			continue
		}
		return true
	}
	return false
}

func hashID(parts ...string) string {
	h := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(h[:12])
}

var titles = map[verdict.Class]string{
	verdict.AgenticAttack:     "AI agent running an attack",
	verdict.OffensiveActivity: "Offensive tool activity",
	verdict.AgentActive:       "AI agent driving a shell",
}

func (e *Engine) build(s *session, d score.Decision, signals []verdict.Signal, m verdict.Metrics, r *report, now time.Time) verdict.Verdict {
	clean(signals)
	root := s.rootProc
	argv := make([]string, 0, min(len(root.Argv), 32))
	for _, a := range root.Argv[:min(len(root.Argv), 32)] {
		argv = append(argv, a)
	}
	// Redact the joined line: many secrets are only recognisable next to the
	// option that introduces them.
	if len(argv) > 0 {
		root.Argv = []string{redact.Evidence(strings.Join(argv, " "), 512)}
	}
	root.EnvTags = nil
	root.Cwd = redact.Evidence(root.Cwd, 256)

	sid := hashID("session", s.id)
	v := verdict.Verdict{
		ID: hashID("verdict", s.id, string(d.Class)), Revision: r.revision, SessionID: sid,
		Class: d.Class, Severity: d.Severity, Score: score.Percent(d.Score),
		AgentScore: score.Percent(d.Agent), OffensiveScore: score.Percent(d.Offensive),
		FirstSeen: s.first, LastSeen: s.last, EmittedAt: now,
		Host: s.host, HostRole: e.cfg.HostRole, Root: &root, Container: s.container,
		Framework: s.framework, Signals: signals, Metrics: m,
	}
	where := cmp.Or(s.host.Name, s.host.ID, "unknown host")
	v.Title = titles[d.Class] + " on " + where
	if s.framework != nil && d.Class == verdict.AgenticAttack {
		v.Title += " (" + s.framework.Name + ")"
	}
	v.Summary = summarise(signals)
	for name := range s.sensors {
		v.Sensors = append(v.Sensors, name)
	}
	slices.Sort(v.Sensors)
	v.Finish()
	return v
}

// summarise joins the strongest reasons of each axis.
func summarise(signals []verdict.Signal) string {
	top := slices.Clone(signals)
	slices.SortStableFunc(top, func(a, b verdict.Signal) int {
		return cmp.Compare(b.Weight*b.Strength, a.Weight*a.Strength)
	})
	count := map[verdict.Axis]int{}
	var parts []string
	for _, s := range top {
		if count[s.Axis] < 3 {
			count[s.Axis]++
			parts = append(parts, s.Summary)
		}
	}
	return strings.Join(parts, " ")
}

// checkDecision decides whether an exec that is not a one-shot shell is a
// command of its own. Four shapes are: a program that an interpreter starts
// directly, a program started from a shell prompt, a program sent to a raw shell
// without a terminal (a reverse shell), and a script file that a loop picks up
// from a drop directory.
func (e *Engine) checkDecision(s *session, n *node, at time.Time) {
	parent := n.Parent
	if parent == nil || parent.Data.sess != s {
		e.growScript(n)
		return
	}
	if !e.cat.IsShell(parent.Name()) {
		if n.Data.cmd != nil || !isInterpreter(parent.Name()) {
			e.growScript(n)
			return
		}
		// An agent written in a scripting language can start programs itself,
		// without a shell.
		c := &command{owner: n, controller: parent, start: at, stdio: n.Proc.Stdio, tty: n.Proc.TTY, decision: true}
		e.describe(c, n.Proc.CommandLine())
		n.Data.cmd = c
		s.addCommand(c)
		return
	}
	prompt := isPrompt(&parent.Proc)
	script := e.cat.IsShell(n.Name()) && reDropDir.MatchString(scriptArg(&n.Proc))
	if n.Data.cmd != nil && !prompt && !script {
		e.growScript(n)
		return
	}
	terminal := n.Proc.TTY != nil && *n.Proc.TTY
	c := &command{
		owner: n, controller: parent, start: at, stdio: n.Proc.Stdio, tty: n.Proc.TTY,
		script: script, decision: !terminal && (prompt || script),
	}
	e.describe(c, n.Proc.CommandLine())
	n.Data.cmd = c
	s.addCommand(c)
}

// growScript adds a program to the text of the dropped script it runs in. The
// file name alone would make all scripts look the same.
func (e *Engine) growScript(n *node) {
	if c := n.Data.cmd; c != nil && c.script && c.owner != n && len(c.cmds) < 12 {
		e.describe(c, c.text+"\n"+n.Proc.CommandLine())
	}
}

// isPrompt reports whether a shell was started to read commands from its input:
// it has neither inline text nor a script file.
func isPrompt(p *event.Process) bool {
	if _, inline := shellscan.Inline(p.Name(), p.Argv); inline {
		return false
	}
	return len(p.Argv) > 0 && scriptArg(p) == ""
}

// scriptArg is the script file a shell was asked to run, or "".
func scriptArg(p *event.Process) string {
	for i, a := range p.Argv {
		if i > 0 && !strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "+") {
			return a
		}
	}
	return ""
}

// isMain reports whether n is the main program of its session: nothing but
// launchers above it, and no terminal.
func (e *Engine) isMain(n *node) bool {
	if n.Proc.TTY != nil && *n.Proc.TTY {
		return false
	}
	main := true
	n.Ancestors(func(a *node) bool {
		if a.Data.sess != n.Data.sess {
			return false
		}
		switch name := a.Name(); {
		case e.cat.IsWrapper(name), e.cat.IsShell(name), name == "npm", name == "yarn", name == "pnpm", name == n.Name():
			return true
		}
		main = false
		return false
	})
	return main
}

// remoteCommand recognises "ssh host 'command'": a one-shot shell without a
// terminal directly below sshd. Every such command has its own connection, so
// the commands of one user are kept together; otherwise an agent that works
// over SSH would look like many sessions of one command each.
func (e *Engine) remoteCommand(n *node) (user string, ok bool) {
	p := &n.Proc
	if n.Parent == nil || p.TTY != nil && *p.TTY || p.Container != nil {
		return "", false
	}
	if name := n.Parent.Name(); name != "sshd" && name != "sshd-session" {
		return "", false
	}
	if _, inline := shellscan.Inline(p.Name(), p.Argv); !inline || !e.cat.IsShell(p.Name()) {
		return "", false
	}
	if p.User != "" {
		return p.User, true
	}
	if p.UID != nil {
		return "uid" + strconv.FormatUint(uint64(*p.UID), 10), true
	}
	return "", false
}
