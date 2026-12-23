package sensor

import (
	"bytes"
	"net/netip"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/theHabesa1/syscadence/internal/catalog"
	"github.com/theHabesa1/syscadence/internal/event"
)

const (
	maxKnown   = 1 << 16 // processes remembered between records
	maxCgroups = 4096
	maxEnviron = 256 << 10
	maxCmdline = 64 << 10
	maxCgroup  = 16 << 10

	openAccess = 0o3 // O_ACCMODE
	openCreate = 0o100
	atFDCWD    = -100

	clockRefresh = time.Minute
	// startSlack covers the rounding of /proc/<pid>/stat, which counts start
	// times in hundredths of a second.
	startSlack = uint64(20 * time.Millisecond)
)

// known is what the decoder remembers about a live process.
type known struct {
	start     uint64
	exe       string
	container string
	oomAdj    int16
	// snapshot is the boot time at which the process was read from /proc, or 0.
	snapshot uint64
}

// is reports whether k describes the process with this start time and not an
// earlier one with the same PID.
func (k known) is(start uint64) bool {
	if k.start > start {
		return k.start-start < startSlack
	}
	return start-k.start < startSlack
}

// decoder turns records into events. It is used from one goroutine.
type decoder struct {
	cat   *catalog.Catalog
	host  event.Host
	clock *bootClock
	procs procSource                   // nil when /proc is not usable
	model func(addr netip.Addr) string // nil when model lookups are off

	procsKnown map[uint32]known
	cgroups    map[uint64]string // cgroup v2 ID -> container ID, "" for none
}

func newDecoder(cat *catalog.Catalog, host event.Host, clock *bootClock, procs procSource, model func(netip.Addr) string) *decoder {
	return &decoder{
		cat: cat, host: host, clock: clock, procs: procs, model: model,
		procsKnown: map[uint32]known{}, cgroups: map[uint64]string{},
	}
}

// decode returns the event for one record. ok is false when the record is valid
// but of no interest. b may be reused after the call.
func (d *decoder) decode(b []byte) (ev event.Event, ok bool, err error) {
	r, err := parseRecord(b)
	if err != nil {
		return event.Event{}, false, err
	}
	d.clock.refresh(r.time)
	ev = event.Event{Time: d.clock.wall(r.time), Sensor: Name, Host: d.host}

	// The previous value has to be looked up before the header updates it.
	var previous *int
	if r.kind == recOOMAdj {
		if k, found := d.procsKnown[r.target]; found {
			previous = event.Ptr(int(k.oomAdj))
		}
	}
	if r.kind == recExec {
		if k, found := d.procsKnown[r.pid]; found && k.is(r.start) && r.time < k.snapshot {
			// The hooks attach before /proc is read. The snapshot already shows
			// the result of this exec.
			return event.Event{}, false, nil
		}
	}
	d.track(&r)
	ev.Proc = d.process(&r.header)

	switch r.kind {
	case recFork:
		ev.Kind = event.KindFork
	case recExec:
		ev.Kind = event.KindExec
		d.exec(ev.Proc, &r)
	case recExit:
		ev.Kind = event.KindExit
		ev.Exit = &event.Exit{Code: int(r.value>>8) & 0xff, Signal: int(r.value) & 0x7f}
		delete(d.procsKnown, r.pid)
	case recConnect:
		ev.Kind = event.KindConnect
		ev.Net = &event.Net{Proto: "tcp", DstIP: r.dst.Addr().String(), DstPort: r.dst.Port()}
		if d.model != nil {
			ev.Net.Domain = d.model(r.dst.Addr())
		}
	case recOOMAdj:
		ev.Kind = event.KindOOMAdj
		ev.OOMAdj = &event.OOMAdj{TargetPID: r.target, Value: int(r.value), Previous: previous}
		if k, found := d.procsKnown[r.target]; found {
			k.oomAdj = int16(r.value)
			d.procsKnown[r.target] = k
		}
	case recSignal:
		ev.Kind = event.KindSignal
		ev.Signal = &event.Signal{Number: int(r.value), TargetPID: r.target}
	case recLandlock:
		// The number of rules is not counted, so Rules stays unset.
		ev.Kind = event.KindSandbox
		ev.Sandbox = &event.Sandbox{Mechanism: "landlock"}
	case recSweep:
		if r.target == 0 || int(r.target) >= len(sweepFiles) || r.value <= 0 {
			return event.Event{}, false, nil
		}
		ev.Kind = event.KindSweep
		ev.Sweep = &event.Sweep{File: sweepFiles[r.target], Targets: int(r.value)}
	default:
		if !d.file(&ev, &r) {
			return event.Event{}, false, nil
		}
	}
	return ev, true, nil
}

// track updates what is known about the acting process. A forked child runs the
// program of its parent until it calls exec. That matters for container
// runtimes, whose children rename themselves before they start the command.
func (d *decoder) track(r *record) {
	k, found := d.procsKnown[r.pid]
	if !found || !k.is(r.start) || r.kind == recFork {
		if r.kind != recFork && r.kind != recExec {
			return // its start was never seen; do not invent one
		}
		k = known{start: r.start, container: d.cgroups[r.cgroupID]}
		if p, ok := d.procsKnown[r.ppid]; ok && p.is(r.parentStart) {
			k.exe = p.exe
			if p.container != "" {
				k.container = p.container
			}
		}
	}
	k.oomAdj = r.oomAdj
	d.remember(r.pid, k)
}

func (d *decoder) remember(pid uint32, k known) {
	if _, found := d.procsKnown[pid]; !found && len(d.procsKnown) >= maxKnown {
		dropSome(d.procsKnown)
	}
	d.procsKnown[pid] = k
}

// dropSome removes about one percent of a full map. Which entries go does not
// matter much: they only fill gaps in later events.
func dropSome[K comparable, V any](m map[K]V) {
	n := len(m)/100 + 1
	for key := range m {
		if n == 0 {
			return
		}
		delete(m, key)
		n--
	}
}

// process describes the acting process as far as any record allows.
func (d *decoder) process(h *header) *event.Process {
	p := &event.Process{
		PID: h.pid, PPID: h.ppid, SID: h.sid, Comm: h.comm, Start: d.clock.start(h.start),
		UID: event.Ptr(h.uid), EUID: event.Ptr(h.euid), TTY: event.Ptr(h.tty),
	}
	if k, ok := d.procsKnown[h.pid]; ok && k.is(h.start) {
		p.Exe = k.exe
		if k.container != "" {
			p.Container = &event.Container{ID: k.container}
		}
	}
	return p
}

// exec fills in the parts that only an exec record has.
func (d *decoder) exec(p *event.Process, r *record) {
	x := r.exec
	k := d.procsKnown[r.pid]

	var dir procDir
	if d.procs != nil {
		// nil when the process has already ended. Everything the engine relies
		// on most comes from the record itself.
		if dir = d.procs.open(r.pid, r.start); dir != nil {
			defer dir.close()
			p.Cwd = dir.link("cwd")
		}
	}
	p.Argv, p.ArgvTruncated = argv(x, dir)
	p.Exe = program(x, k.exe, p.Argv, p.Cwd, dir)

	kinds := make([]string, 3)
	for i := range kinds {
		kinds[i] = stdioKind(x.stdioMode[i], x.stdioRdev[i])
	}
	if kinds[0]+kinds[1]+kinds[2] != "" {
		p.Stdio = kinds
	}
	if dir != nil {
		p.EnvTags = envTags(dir, d.cat)
	}

	id := d.containerOf(r, dir)
	p.Container = nil
	if x.pidNS != 0 && x.parentPIDNS != 0 && x.nsPID != 0 {
		// The first process of a namespace also has its parent outside. It is
		// the container itself and was not injected.
		injected := x.pidNS != x.parentPIDNS && x.nsPID != 1
		if id != "" || injected {
			p.Container = &event.Container{ID: id, Injected: event.Ptr(injected)}
		}
	} else if id != "" {
		p.Container = &event.Container{ID: id}
	}
	if id == "" && d.procs != nil {
		p.User = d.procs.userName(r.uid)
	}

	k.exe, k.container = p.Exe, id
	d.remember(r.pid, k)
}

// argv returns the arguments. When the record holds only a part of them, or
// nothing, /proc has the rest as long as the process has not changed it.
func argv(x *execRecord, dir procDir) (args []string, truncated bool) {
	b := x.args
	truncated = uint64(x.argsTotal) > uint64(len(b))
	if truncated && dir != nil {
		if full := dir.read("cmdline", maxCmdline); len(full) > len(b) && bytes.HasPrefix(full, b) {
			b, truncated = full, uint64(x.argsTotal) > uint64(len(full))
		}
	}
	return splitArgs(b), truncated
}

// program returns the path of the running program. The record names the file as
// the caller gave it, which is better than /proc/<pid>/exe in one respect: every
// applet of a busybox container has the same exe link.
func program(x *execRecord, previous string, args []string, cwd string, dir procDir) string {
	link := func(otherwise string) string {
		if dir != nil {
			if exe := cleanLink(dir.link("exe")); exe != "" {
				return exe
			}
		}
		return otherwise
	}
	switch exe := x.exe; {
	case exe == "" || x.exeCut:
		return link(exe)
	case exe == "/proc/self/exe" || exe == "/proc/thread-self/exe":
		if previous != "" {
			return previous
		}
		return link(exe)
	case strings.HasPrefix(exe, "/dev/fd/") || strings.HasPrefix(exe, "/proc/self/fd/"):
		// Container runtimes run a sealed copy of themselves before they touch
		// a container. It is the same program under another name.
		if b := event.BaseName(previous); b == "crun" || b == "runc" && len(args) > 1 && args[1] == "init" {
			return previous
		}
		return link(exe)
	case !strings.HasPrefix(exe, "/") && cwd != "":
		return path.Join(cwd, exe)
	default:
		return exe
	}
}

// cleanLink removes the mark that the kernel puts behind the name of a file that
// was unlinked while running.
func cleanLink(s string) string { return strings.TrimSuffix(s, " (deleted)") }

// containerOf finds the container ID: in the name of the cgroup, which the
// kernel program sends, or in /proc/<pid>/cgroup, which also covers cgroup v1
// and services inside a container.
func (d *decoder) containerOf(r *record, dir procDir) string {
	if id := containerID(r.exec.cgroup); id != "" {
		d.rememberCgroup(r.cgroupID, id)
		return id
	}
	if id, ok := d.cgroups[r.cgroupID]; ok {
		return id
	}
	if dir != nil {
		if b := dir.read("cgroup", maxCgroup); len(b) > 0 {
			id := containerID(string(b))
			// Only on a pure v2 host does the cgroup ID stand for the whole
			// answer. With v1 all containers may share one ID.
			if onlyV2(b) {
				d.rememberCgroup(r.cgroupID, id)
			}
			return id
		}
	}
	return d.procsKnown[r.pid].container
}

func (d *decoder) rememberCgroup(id uint64, container string) {
	if len(d.cgroups) >= maxCgroups {
		dropSome(d.cgroups)
	}
	d.cgroups[id] = container
}

// file handles open, chmod and unlink. It reports whether the event is wanted.
func (d *decoder) file(ev *event.Event, r *record) bool {
	name := d.resolve(r)
	if name == "" {
		return false
	}
	f := &event.File{Path: name}
	ev.File = f
	switch r.kind {
	case recOpen:
		ev.Kind = event.KindOpen
		f.Write, f.Create = r.flags&openAccess != 0, r.flags&openCreate != 0
		return f.Create && inDropDir(name) || d.cat.SecretKind(name) != ""
	case recChmod:
		ev.Kind = event.KindChmod
		f.Mode = r.mode
		return true
	case recUnlink:
		ev.Kind = event.KindUnlink
		return inDropDir(name)
	}
	return false
}

// resolve makes the path of a file call absolute. Symbolic links are not
// followed. A relative path of a process that has already ended keeps a leading
// "./", which says that its directory is unknown.
func (d *decoder) resolve(r *record) string {
	if r.path == "" || strings.HasPrefix(r.path, "/") {
		return cleanPath(r.path)
	}
	if d.procs != nil {
		if dir := d.procs.open(r.pid, r.start); dir != nil {
			defer dir.close()
			link := "cwd"
			if r.dirFD != atFDCWD {
				link = "fd/" + strconv.Itoa(int(r.dirFD))
			}
			if base := cleanLink(dir.link(link)); strings.HasPrefix(base, "/") {
				return path.Join(base, r.path)
			}
		}
	}
	return "./" + r.path
}

func cleanPath(p string) string {
	if p == "" {
		return ""
	}
	return path.Clean(p)
}

// bootClock converts kernel times, which count from boot, to wall-clock times.
type bootClock struct {
	// offset returns wall minus boot time now, and false when it cannot be read.
	offset func() (time.Duration, bool)
	// first is the offset at start and is never changed. Start times are part of
	// a process's identity, so they must not move when the clock is corrected.
	first   time.Duration
	current time.Duration
	read    uint64 // boot time of the last refresh
}

func newBootClock(offset func() (time.Duration, bool)) (*bootClock, bool) {
	o, ok := offset()
	return &bootClock{offset: offset, first: o, current: o}, ok
}

// refresh follows corrections of the wall clock, at most once a minute.
func (c *bootClock) refresh(boot uint64) {
	if boot < c.read || boot-c.read < uint64(clockRefresh) {
		return
	}
	c.read = boot
	if o, ok := c.offset(); ok {
		c.current = o
	}
}

func (c *bootClock) wall(boot uint64) time.Time {
	return time.Unix(0, int64(boot)+int64(c.current)).UTC()
}

func (c *bootClock) start(boot uint64) time.Time {
	if boot == 0 {
		return time.Time{}
	}
	return time.Unix(0, int64(boot)+int64(c.first)).UTC()
}
