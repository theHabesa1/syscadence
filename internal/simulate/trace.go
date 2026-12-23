package simulate

import (
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/theHabesa1/syscadence/internal/catalog"
	"github.com/theHabesa1/syscadence/internal/event"
)

// maxConnects bounds the connections of one process in a trace.
const maxConnects = 40

// trace collects the events of one host. Several actors may write to it with
// their own clocks; finish puts everything in time order.
type trace struct {
	r      *rand.Rand
	host   event.Host
	sensor string
	start  time.Time
	events []event.Event

	next  uint32            // next provisional PID
	fixed map[uint32]uint32 // provisional PID to a PID that must not change

	missing map[string]bool    // programs that are not installed
	files   map[string]string  // shell scripts by path, run by "sh file"
	custom  map[string]program // behaviour of a program or script by name
	answers map[string]string  // value of a command substitution by its text
	names   map[string]string  // host name to address
	proxy   string             // "ip:port" that all web clients go through
}

func newTrace(r *rand.Rand, start time.Time, host string) *trace {
	return &trace{
		r: r, start: start, sensor: "ebpf",
		host:    event.Host{Name: host, OS: "linux"},
		next:    1 << 20,
		fixed:   map[uint32]uint32{},
		missing: map[string]bool{}, files: map[string]string{},
		custom: map[string]program{"gcc": runCompiler}, answers: map[string]string{}, names: map[string]string{},
	}
}

func (t *trace) emit(e event.Event) {
	e.Sensor, e.Host = t.sensor, t.host
	e.Time = e.Time.UTC().Truncate(time.Microsecond)
	t.events = append(t.events, e)
}

// finish sorts the events and gives the processes their final PIDs in the order
// in which they appear. Actors run one after the other in the generator, so
// their provisional PIDs would show which of them was generated first.
func (t *trace) finish() []event.Event {
	slices.SortStableFunc(t.events, func(a, b event.Event) int { return a.Time.Compare(b.Time) })
	final := map[uint32]uint32{0: 0}
	for from, to := range t.fixed {
		final[from] = to
	}
	next := 600 + t.r.Uint32N(500)
	inUse := false
	number := func(pid *uint32) {
		if got, ok := final[*pid]; ok {
			*pid = got
			return
		}
		// Other processes of the host take numbers too.
		next += 1 + uint32(t.r.ExpFloat64()*0.4)
		final[*pid] = next
		*pid = next
	}
	for i := range t.events {
		e := &t.events[i]
		if !inUse && e.Time.After(t.start.Add(time.Millisecond)) {
			// Everything before this moment was started at boot.
			inUse = true
			next += 20000 + t.r.Uint32N(200000)
		}
		if p := e.Proc; p != nil {
			number(&p.PPID)
			number(&p.PID)
			number(&p.SID)
			if p.Parent != nil {
				number(&p.Parent.PPID)
				number(&p.Parent.PID)
			}
		}
		if e.Signal != nil {
			number(&e.Signal.TargetPID)
		}
		if e.OOMAdj != nil {
			number(&e.OOMAdj.TargetPID)
		}
	}
	return t.events
}

// after returns a moment a little later: the cost of a system call or two.
func (t *trace) after(at time.Time) time.Time {
	return at.Add(200*time.Microsecond + time.Duration(t.r.ExpFloat64()*float64(300*time.Microsecond)))
}

// chance is true with probability p.
func (t *trace) chance(p float64) bool { return t.r.Float64() < p }

func (t *trace) between(lo, hi time.Duration) time.Duration {
	return lo + time.Duration(t.r.Int64N(int64(hi-lo)+1))
}

const hexDigits = "0123456789abcdef"

func (t *trace) hex(n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = hexDigits[t.r.IntN(16)]
	}
	return string(b)
}

const alphanumerics = "abcdefghijklmnopqrstuvwxyz0123456789"

func (t *trace) word(n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = alphanumerics[t.r.IntN(len(alphanumerics))]
	}
	return string(b)
}

// proc is one live process. The embedded event.Process describes its current
// program.
type proc struct {
	event.Process
	t    *trace
	box  *container
	gone bool
}

// container is one container. The sensor describes a process in three ways: by
// ID alone, as started inside, or as injected from outside.
type container struct{ ref, inside, injected *event.Container }

func (t *trace) container() *container {
	id := t.hex(64)
	return &container{
		ref:      &event.Container{ID: id},
		inside:   &event.Container{ID: id, Injected: event.Ptr(false)},
		injected: &event.Container{ID: id, Injected: event.Ptr(true)},
	}
}

func (p *proc) enter(c *container) *proc {
	p.box, p.Container = c, c.inside
	return p
}

// boot adds a process that was already running when the sensor started. The
// sensor reports those from its /proc snapshot as exec events.
func (t *trace) boot(parent *proc, uptime time.Duration, argv ...string) *proc {
	return t.bootWith(parent, uptime, nil, argv...)
}

// bootWith calls prepare before the process is reported.
func (t *trace) bootWith(parent *proc, uptime time.Duration, prepare func(*proc), argv ...string) *proc {
	t.next++
	started := t.start.Add(-uptime).UTC().Truncate(time.Microsecond)
	p := &proc{t: t, Process: event.Process{PID: t.next, Start: started,
		UID: event.Ptr(uint32(0)), EUID: event.Ptr(uint32(0)), User: "root", TTY: event.Ptr(false),
		Stdio: []string{"null", "socket", "socket"}}}
	p.SID = p.PID
	if parent != nil {
		p.PPID, p.Cwd = parent.PID, parent.Cwd
		p.UID, p.EUID, p.User = parent.UID, parent.EUID, parent.User
		p.EnvTags = parent.EnvTags
		if *parent.TTY { // started at a prompt
			p.TTY, p.Stdio, p.SID = parent.TTY, parent.Stdio, parent.SID
		}
		if parent.box != nil {
			p.enter(parent.box)
		}
	}
	if p.Cwd == "" {
		p.Cwd = "/"
	}
	if prepare != nil {
		prepare(p)
	}
	p.program(argv)
	t.emit(event.Event{Time: t.start, Kind: event.KindExec, Proc: p.full()})
	return p
}

// systemd boots PID 1.
func (t *trace) systemd() *proc {
	p := t.boot(nil, 40*24*time.Hour, "/usr/lib/systemd/systemd", "--switched-root", "--system")
	t.fixed[p.PID] = 1
	return p
}

// as changes the user of a process that has not executed anything yet.
func (p *proc) as(uid uint32, user string) *proc {
	p.UID, p.EUID, p.User = event.Ptr(uid), event.Ptr(uid), user
	return p
}

func (p *proc) full() *event.Process {
	c := p.Process
	return &c
}

// brief is what an event other than exec says about its process.
func (p *proc) brief() *event.Process {
	b := &event.Process{PID: p.PID, PPID: p.PPID, SID: p.SID, Start: p.Start, Comm: p.Comm, Exe: p.Exe,
		UID: p.UID, EUID: p.EUID, TTY: p.TTY}
	if p.box != nil {
		b.Container = p.box.ref
	}
	return b
}

func (p *proc) program(argv []string) {
	if _, script := p.t.files[p.abs(argv[0])]; script && strings.Contains(argv[0], "/") {
		argv = append([]string{"/bin/bash"}, argv...) // the kernel puts the interpreter in front
		p.Argv, p.Exe = argv, p.abs(argv[1])
		p.Comm = p.Exe[strings.LastIndexByte(p.Exe, '/')+1:]
		p.Comm = p.Comm[:min(len(p.Comm), 15)]
		return
	}
	p.Argv = argv
	p.Exe = programPath(argv[0])
	if name, _ := scriptArgs(argv); interpreters[name] == argv[0] && len(argv) > 1 {
		p.Exe = argv[1] // the sensor names the script, not its interpreter
	}
	comm := p.Exe[strings.LastIndexByte(p.Exe, '/')+1:]
	p.Comm = comm[:min(len(comm), 15)] // the kernel keeps 15 characters
}

// fork creates a child that still runs the parent's program.
func (p *proc) fork(at time.Time) *proc {
	p.t.next++
	c := &proc{t: p.t, Process: p.Process, box: p.box}
	if p.box != nil {
		c.Container = p.box.inside
	}
	c.PID, c.PPID, c.Start = p.t.next, p.PID, at.UTC().Truncate(time.Microsecond)
	p.t.emit(event.Event{Time: at, Kind: event.KindFork, Proc: c.brief()})
	return c
}

// exec replaces the program of the process.
func (p *proc) exec(at time.Time, argv ...string) *proc {
	p.program(argv)
	p.t.emit(event.Event{Time: at, Kind: event.KindExec, Proc: p.full()})
	return p
}

// spawn is fork and exec. ready is the moment the new program runs.
func (p *proc) spawn(at time.Time, argv ...string) (c *proc, ready time.Time) {
	c = p.fork(at)
	ready = p.t.after(at)
	return c.exec(ready, argv...), ready
}

// spawnIO is spawn with other standard files than the parent has.
func (p *proc) spawnIO(at time.Time, in, out, errs string, argv ...string) (c *proc, ready time.Time) {
	c = p.fork(at)
	c.stdio(in, out, errs)
	ready = p.t.after(at)
	return c.exec(ready, argv...), ready
}

// exit ends the process. A process ends once.
func (p *proc) exit(at time.Time, code int) {
	if p.gone {
		return
	}
	p.gone = true
	p.t.emit(event.Event{Time: at, Kind: event.KindExit, Proc: p.brief(), Exit: &event.Exit{Code: code}})
}

// killed ends the process through a signal.
func (p *proc) killed(at time.Time, signal int) {
	if p.gone {
		return
	}
	p.gone = true
	p.t.emit(event.Event{Time: at, Kind: event.KindExit, Proc: p.brief(), Exit: &event.Exit{Signal: signal}})
}

func (p *proc) signal(at time.Time, target *proc, number int) {
	p.t.emit(event.Event{Time: at, Kind: event.KindSignal, Proc: p.brief(),
		Signal: &event.Signal{Number: number, TargetPID: target.PID}})
}

// stdio sets what the next program finds on its standard descriptors.
func (p *proc) stdio(in, out, err string) *proc {
	p.Stdio = []string{in, out, err}
	return p
}

// setsid makes the process the leader of a new session without a terminal.
func (p *proc) setsid() *proc {
	p.SID, p.TTY = p.PID, event.Ptr(false)
	return p
}

// tag adds an environment marker that children inherit.
func (p *proc) tag(name, value string) *proc {
	tags := map[string]string{name: value}
	for k, v := range p.EnvTags {
		tags[k] = v
	}
	p.EnvTags = tags
	return p
}

// open reads or writes a file. The sensor reports watched files, and new files
// in directories that everybody can write to.
func (p *proc) open(at time.Time, path string, write bool) {
	path = p.abs(path)
	if !(write && dropDir(path)) && catalog.Default().SecretKind(path) == "" {
		return
	}
	p.t.emit(event.Event{Time: at, Kind: event.KindOpen, Proc: p.brief(),
		File: &event.File{Path: path, Write: write, Create: write}})
}

func (p *proc) unlink(at time.Time, path string) {
	if path = p.abs(path); dropDir(path) {
		p.t.emit(event.Event{Time: at, Kind: event.KindUnlink, Proc: p.brief(), File: &event.File{Path: path}})
	}
}

func (p *proc) chmod(at time.Time, path string, mode uint32) {
	p.t.emit(event.Event{Time: at, Kind: event.KindChmod, Proc: p.brief(),
		File: &event.File{Path: p.abs(path), Mode: mode}})
}

func (p *proc) sweep(at time.Time, file string, targets int) {
	p.t.emit(event.Event{Time: at, Kind: event.KindSweep, Proc: p.brief(),
		Sweep: &event.Sweep{File: file, Targets: targets}})
}

func (p *proc) abs(path string) string {
	if strings.HasPrefix(path, "/") || p.Cwd == "" {
		return path
	}
	return strings.TrimSuffix(p.Cwd, "/") + "/" + strings.TrimPrefix(path, "./")
}

// dropDir lists the directories in which the sensor reports new files.
func dropDir(path string) bool {
	for _, d := range []string{"/tmp/", "/var/tmp/", "/dev/shm/", "/var/www/", "/srv/", "/usr/share/nginx/"} {
		if strings.HasPrefix(path, d) {
			return true
		}
	}
	return false
}

// connect opens a TCP connection to a host name or address.
func (p *proc) connect(at time.Time, host string, port uint16) {
	n := &event.Net{Proto: "tcp", DstIP: p.t.address(host), DstPort: port}
	if catalog.Default().IsLLMDomain(host) {
		n.Domain = host // the sensor resolves model names and no others
	}
	p.t.emit(event.Event{Time: at, Kind: event.KindConnect, Proc: p.brief(), Net: n})
}

// address resolves a name to a stable documentation address.
func (t *trace) address(host string) string {
	if ip, ok := t.names[host]; ok {
		return ip
	}
	if host == "localhost" {
		return "127.0.0.1"
	}
	if host == "" || host[0] >= '0' && host[0] <= '9' || strings.Contains(host, ":") {
		return host
	}
	h := uint32(2166136261)
	for i := range len(host) {
		h = (h ^ uint32(host[i])) * 16777619
	}
	return "203.0.113." + strconv.Itoa(int(h%250)+2)
}
