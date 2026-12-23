package sensor

import (
	"bytes"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/theHabesa1/syscadence/internal/catalog"
	"github.com/theHabesa1/syscadence/internal/event"
)

// procSource gives access to /proc. The Linux implementation is in
// proc_linux.go; tests use a map.
type procSource interface {
	// open returns the directory of a process, or nil when the process has ended
	// or the PID now belongs to another one. start is on the boot clock.
	open(pid uint32, start uint64) procDir
	// openAny is open without the check of the start time.
	openAny(pid uint32) procDir
	// pids lists all processes.
	pids() []uint32
	// userName returns the host's name for a user ID, or "".
	userName(uid uint32) string
}

// procDir is /proc/<pid>. It stays bound to one process: after the process has
// ended every read fails, even if the PID is used again.
type procDir interface {
	read(name string, max int) []byte // nil on failure
	link(name string) string          // "" on failure
	close()
}

// tick is the unit of start times in /proc/<pid>/stat. USER_HZ is 100 on amd64
// and arm64.
const tick = uint64(10_000_000)

type procStat struct {
	comm    string
	state   byte
	ppid    uint32
	session uint32
	tty     bool
	start   uint64 // nanoseconds since boot, rounded down to a tick
}

// parseStat reads the fields it needs from /proc/<pid>/stat. The process chooses
// its own name, which may hold spaces and parentheses, so the fields are counted
// from the last parenthesis.
func parseStat(b []byte) (procStat, bool) {
	var s procStat
	first, last := bytes.IndexByte(b, '('), bytes.LastIndexByte(b, ')')
	if first < 0 || last < first {
		return s, false
	}
	s.comm = string(b[first+1 : last])
	f := bytes.Fields(b[last+1:])
	if len(f) < 20 || len(f[0]) != 1 { // field 22 of stat is f[19]
		return s, false
	}
	s.state = f[0][0]
	ppid, err1 := strconv.ParseUint(string(f[1]), 10, 32)
	session, err2 := strconv.ParseInt(string(f[3]), 10, 32)
	start, err3 := strconv.ParseUint(string(f[19]), 10, 64)
	if err1 != nil || err2 != nil || err3 != nil || start > 1<<63/tick {
		return s, false
	}
	s.ppid, s.session, s.start = uint32(ppid), uint32(max(session, 0)), start*tick
	s.tty = string(f[4]) != "0"
	return s, true
}

// parseStatus returns the real and effective user ID and the PID inside the
// innermost namespace from /proc/<pid>/status.
func parseStatus(b []byte) (uid, euid *uint32, nsPID uint32) {
	for line := range bytes.Lines(b) {
		key, value, _ := bytes.Cut(line, []byte(":"))
		f := strings.Fields(string(value))
		switch string(key) {
		case "Uid":
			if len(f) >= 2 {
				r, err1 := strconv.ParseUint(f[0], 10, 32)
				e, err2 := strconv.ParseUint(f[1], 10, 32)
				if err1 == nil && err2 == nil {
					uid, euid = event.Ptr(uint32(r)), event.Ptr(uint32(e))
				}
			}
		case "NSpid":
			if len(f) > 0 {
				if n, err := strconv.ParseUint(f[len(f)-1], 10, 32); err == nil {
					nsPID = uint32(n)
				}
			}
		}
	}
	return uid, euid, nsPID
}

// envTags reads the environment of a process and keeps the allow-listed markers
// only. Everything else in it may be a secret, so the buffer is cleared.
func envTags(dir procDir, cat *catalog.Catalog) map[string]string {
	b := dir.read("environ", maxEnviron)
	defer clear(b)
	return parseEnviron(b, cat)
}

func parseEnviron(b []byte, cat *catalog.Catalog) map[string]string {
	var tags map[string]string
	for len(b) > 0 {
		var entry []byte
		entry, b, _ = bytes.Cut(b, []byte{0})
		name, value, ok := bytes.Cut(entry, []byte("="))
		// The length check keeps long values from becoming strings.
		if !ok || len(name) > 64 || !cat.IsEnvTag(string(name)) {
			continue
		}
		if tags == nil {
			tags = map[string]string{}
		}
		if _, dup := tags[string(name)]; !dup {
			tags[string(name)] = string(value[:min(len(value), 128)])
		}
	}
	return tags
}

// containerID returns the innermost container ID in a cgroup name, a cgroup path
// or the contents of /proc/<pid>/cgroup. Docker, containerd, CRI-O and Podman all
// use 64 hexadecimal digits, with a prefix that depends on the runtime and the
// cgroup driver.
func containerID(s string) string {
	id := ""
	for part := range strings.FieldsFuncSeq(s, func(r rune) bool { return r == '/' || r == '\n' }) {
		// conmon supervises a container from outside and has its own scope.
		if strings.Contains(part, "conmon-") {
			continue
		}
		if x := hex64(part); x != "" {
			id = x
		}
	}
	return id
}

// hex64 returns the first run of exactly 64 lower-case hexadecimal digits.
func hex64(s string) string {
	run := 0
	for i := 0; i <= len(s); i++ {
		if i < len(s) && (s[i] >= '0' && s[i] <= '9' || s[i] >= 'a' && s[i] <= 'f') {
			run++
			continue
		}
		if run == 64 {
			return s[i-64 : i]
		}
		run = 0
	}
	return ""
}

// onlyV2 reports whether /proc/<pid>/cgroup has the single line of a host
// without cgroup v1 hierarchies.
func onlyV2(b []byte) bool {
	b = bytes.TrimSuffix(b, []byte("\n"))
	return bytes.HasPrefix(b, []byte("0::")) && !bytes.Contains(b, []byte("\n"))
}

// linkKind names what a /proc/<pid>/fd link points at, in the terms of
// event.Process.Stdio.
func linkKind(link string) string {
	switch {
	case strings.HasPrefix(link, "pipe:"):
		return "pipe"
	case strings.HasPrefix(link, "socket:"):
		return "socket"
	case link == "/dev/null":
		return "null"
	case strings.HasPrefix(link, "/dev/pts/"), strings.HasPrefix(link, "/dev/tty"), link == "/dev/console":
		return "tty"
	case strings.HasPrefix(link, "/") && !strings.HasPrefix(link, "/dev/"):
		return "file"
	}
	return ""
}

// parsePasswd reads user names from /etc/passwd. The first entry for an ID wins,
// as in the C library.
func parsePasswd(b []byte) map[uint32]string {
	names := map[uint32]string{}
	for line := range bytes.Lines(b) {
		f := strings.SplitN(string(line), ":", 4)
		if len(f) < 4 || f[0] == "" || strings.HasPrefix(f[0], "#") {
			continue
		}
		uid, err := strconv.ParseUint(f[2], 10, 32)
		if err != nil || len(names) >= 1<<16 {
			continue
		}
		if _, dup := names[uint32(uid)]; !dup {
			names[uint32(uid)] = f[0]
		}
	}
	return names
}

// snapshot describes the processes that already run, parents before children, as
// exec events with their true start time. It also teaches the decoder about
// them. Processes that started at boot time before or later are left out: their
// own records are in the ring buffer. now is the current boot time.
func (d *decoder) snapshot(before, now uint64) []event.Event {
	if d.procs == nil {
		return nil
	}
	type entry struct {
		start uint64
		ev    event.Event
	}
	var found []entry
	for _, pid := range d.procs.pids() {
		if dir := d.procs.openAny(pid); dir != nil {
			if s, ok := parseStat(dir.read("stat", 4096)); ok && s.start < before {
				if ev, ok := d.running(pid, s, dir, now); ok {
					found = append(found, entry{s.start, ev})
				}
			}
			dir.close()
		}
	}
	slices.SortStableFunc(found, func(a, b entry) int {
		switch {
		case a.start < b.start:
			return -1
		case a.start > b.start:
			return 1
		}
		return int(a.ev.Proc.PID) - int(b.ev.Proc.PID)
	})
	events := make([]event.Event, len(found))
	for i, f := range found {
		events[i] = f.ev
	}
	return events
}

// running describes one existing process.
func (d *decoder) running(pid uint32, s procStat, dir procDir, now uint64) (event.Event, bool) {
	if s.state == 'Z' || s.state == 'X' {
		return event.Event{}, false // already ended
	}
	args := splitArgs(dir.read("cmdline", maxCmdline))
	exe := cleanLink(dir.link("exe"))
	if exe == "" && len(args) == 0 {
		return event.Event{}, false // a kernel thread
	}
	p := &event.Process{
		PID: pid, PPID: s.ppid, SID: s.session, Comm: s.comm, Start: d.clock.start(s.start),
		Exe: applet(exe, args), Argv: args, Cwd: dir.link("cwd"), TTY: event.Ptr(s.tty),
		EnvTags: envTags(dir, d.cat),
	}
	var nsPID uint32
	p.UID, p.EUID, nsPID = parseStatus(dir.read("status", 16<<10))

	// These are the streams as they are now; a program may have replaced the
	// ones it was started with.
	kinds := []string{linkKind(dir.link("fd/0")), linkKind(dir.link("fd/1")), linkKind(dir.link("fd/2"))}
	if kinds[0]+kinds[1]+kinds[2] != "" {
		p.Stdio = kinds
	}

	id := containerID(string(dir.read("cgroup", maxCgroup)))
	if id != "" {
		p.Container = &event.Container{ID: id, Injected: d.injected(s.ppid, dir, nsPID)}
	} else if p.UID != nil {
		p.User = d.procs.userName(*p.UID)
	}

	k := known{start: s.start, exe: p.Exe, container: id, snapshot: now}
	if adj, err := strconv.ParseInt(strings.TrimSpace(string(dir.read("oom_score_adj", 16))), 10, 16); err == nil {
		k.oomAdj = int16(adj)
	}
	d.remember(pid, k)
	return event.Event{
		Time: p.Start, Kind: event.KindExec, Sensor: Name, Host: d.host, Proc: p,
	}, true
}

// injected compares the PID namespaces of a process and its parent. It returns
// nil when one of them cannot be read.
func (d *decoder) injected(ppid uint32, dir procDir, nsPID uint32) *bool {
	own := dir.link("ns/pid")
	if own == "" || nsPID == 0 || ppid == 0 {
		return nil
	}
	parent := d.procs.openAny(ppid)
	if parent == nil {
		return nil
	}
	defer parent.close()
	theirs := parent.link("ns/pid")
	if theirs == "" {
		return nil
	}
	return event.Ptr(own != theirs && nsPID != 1)
}

// applet names the command behind a multi-call binary: the exe link of every
// busybox applet is busybox itself.
func applet(exe string, args []string) string {
	switch path.Base(exe) {
	case "busybox", "toybox", "coreutils":
		if len(args) > 0 {
			if name := strings.TrimPrefix(path.Base(args[0]), "-"); name != "" && name != "." && name != "/" {
				return path.Join(path.Dir(exe), name)
			}
		}
	}
	return exe
}
