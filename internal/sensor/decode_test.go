package sensor

import (
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/theHabesa1/syscadence/internal/catalog"
	"github.com/theHabesa1/syscadence/internal/event"
)

const (
	hexA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	hexB = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
)

// fakeProc is a /proc made of maps. Links and files share one name space.
type fakeProc map[uint32]map[string]string

type fakeDir map[string]string

func (p fakeProc) openAny(pid uint32) procDir {
	if d, ok := p[pid]; ok {
		return fakeDir(d)
	}
	return nil
}

func (p fakeProc) open(pid uint32, start uint64) procDir {
	d := p.openAny(pid)
	if d == nil {
		return nil
	}
	if s, ok := parseStat(d.read("stat", 4096)); !ok || !(known{start: s.start}).is(start) {
		return nil
	}
	return d
}

func (p fakeProc) pids() (pids []uint32) {
	for pid := range p {
		pids = append(pids, pid)
	}
	return pids
}

func (p fakeProc) userName(uid uint32) string { return map[uint32]string{0: "root", 1000: "dev"}[uid] }

func (d fakeDir) read(name string, max int) []byte {
	s, ok := d[name]
	if !ok {
		return nil
	}
	return []byte(s[:min(len(s), max)])
}
func (d fakeDir) link(name string) string { return d[name] }
func (d fakeDir) close()                  {}

// stat400 is a stat line of a process that started 4 s after boot.
const stat400 = "4101 (sh) S 4100 4101 4101 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 400 0 0"

var bootedAt = time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)

func testDecoder(procs procSource) *decoder {
	clock, _ := newBootClock(func() (time.Duration, bool) { return time.Duration(bootedAt.UnixNano()), true })
	return newDecoder(catalog.Default(), event.Host{Name: "web-1", OS: "linux"}, clock, procs, nil)
}

func mustDecode(t *testing.T, d *decoder, b raw) event.Event {
	t.Helper()
	ev, ok, err := d.decode(b)
	if err != nil || !ok {
		t.Fatalf("decode: ok=%v err=%v", ok, err)
	}
	if err := ev.Validate(); err != nil {
		t.Fatal(err)
	}
	if ev.Sensor != "ebpf" || ev.Host.Name != "web-1" {
		t.Fatalf("sensor %q, host %q", ev.Sensor, ev.Host.Name)
	}
	return ev
}

func TestExec(t *testing.T) {
	d := testDecoder(nil)
	pipe := uint16(modeFIFO | 0o600)
	ev := mustDecode(t, d, execRaw("/bin/sh", "sh", "-c", "id; uname -a").
		stdio([3]uint16{modeChar | 0o666, pipe, pipe}, [3]uint32{1<<20 | 3, 0, 0}).u32(offEUID, 0))
	p := ev.Proc
	if ev.Kind != event.KindExec || p.PID != 4101 || p.PPID != 4100 || p.SID != 4101 {
		t.Errorf("identity: %s %+v", ev.Kind, p)
	}
	if p.Exe != "/bin/sh" || p.Comm != "sh" || !slices.Equal(p.Argv, []string{"sh", "-c", "id; uname -a"}) || p.ArgvTruncated {
		t.Errorf("program: %q %q %v", p.Exe, p.Argv, p.ArgvTruncated)
	}
	if !slices.Equal(p.Stdio, []string{"null", "pipe", "pipe"}) || p.TTY == nil || *p.TTY {
		t.Errorf("stdio %q, tty %v", p.Stdio, p.TTY)
	}
	if *p.UID != 1000 || *p.EUID != 0 {
		t.Errorf("uid %d, euid %d", *p.UID, *p.EUID)
	}
	if !p.Start.Equal(bootedAt.Add(4*time.Second)) || !ev.Time.Equal(bootedAt.Add(5*time.Second)) {
		t.Errorf("start %v, time %v", p.Start, ev.Time)
	}
	if p.Container != nil || p.EnvTags != nil || p.Cwd != "" || p.User != "" {
		t.Errorf("made up details: %+v", p)
	}
}

func TestExecUnknownStdioIsLeftOut(t *testing.T) {
	if p := mustDecode(t, testDecoder(nil), execRaw("/bin/id", "id")).Proc; p.Stdio != nil {
		t.Errorf("got %q, want none", p.Stdio)
	}
}

func TestExecDetailsFromProc(t *testing.T) {
	long := "sh\x00-c\x00" + strings.Repeat("x", argsMax)
	proc := fakeProc{4101: {
		"stat": stat400, "cwd": "/workspace/i01", "exe": "/usr/bin/dash",
		"environ": "PATH=/bin\x00AWS_SECRET_ACCESS_KEY=do-not-collect\x00CLAUDECODE=1\x00STRIX_AGENT_ID=0a1b2c3d\x00",
		"cmdline": long + "\x00",
	}}
	b := execRaw("/bin/sh", "sh", "-c", "id")
	p := mustDecode(t, testDecoder(proc), b).Proc
	if p.Cwd != "/workspace/i01" || p.User != "dev" {
		t.Errorf("cwd %q, user %q", p.Cwd, p.User)
	}
	if want := map[string]string{"CLAUDECODE": "1", "STRIX_AGENT_ID": "0a1b2c3d"}; !reflect.DeepEqual(p.EnvTags, want) {
		t.Errorf("environment: got %v, want %v", p.EnvTags, want)
	}
	if p.Exe != "/bin/sh" {
		t.Errorf("the path given to exec should win over the resolved link, got %q", p.Exe)
	}

	// The record holds a part of a long command, /proc the whole.
	cut := newRaw(recExec, offArgs+argsMax).str(offExe, "/bin/sh").u32(offArgsLen, argsMax).u32(offArgsTotal, uint32(len(long)+1))
	copy(cut[offArgs:], long)
	if p := mustDecode(t, testDecoder(proc), cut).Proc; p.ArgvTruncated || len(p.Argv) != 3 || len(p.Argv[2]) != argsMax {
		t.Errorf("truncated=%v with %d arguments", p.ArgvTruncated, len(p.Argv))
	}
	// The process has overwritten its command line: keep what the kernel saw.
	proc[4101]["cmdline"] = "nothing to see\x00"
	if p := mustDecode(t, testDecoder(proc), cut).Proc; !p.ArgvTruncated || p.Argv[0] != "sh" {
		t.Errorf("truncated=%v, argv[0]=%q", p.ArgvTruncated, p.Argv[0])
	}
}

func TestExecIgnoresReusedPID(t *testing.T) {
	proc := fakeProc{4101: {
		"stat": strings.Replace(stat400, " 400 ", " 900 ", 1), "cwd": "/root", "environ": "CLAUDECODE=1\x00",
	}}
	if p := mustDecode(t, testDecoder(proc), execRaw("/bin/sh", "sh")).Proc; p.Cwd != "" || p.EnvTags != nil {
		t.Errorf("took details from another process: %+v", p)
	}
}

func TestProgramPath(t *testing.T) {
	x := func(exe string) *execRecord { return &execRecord{exe: exe} }
	dir := fakeDir{"exe": "/usr/bin/real (deleted)"}
	for _, c := range []struct {
		name string
		x    *execRecord
		prev string
		args []string
		cwd  string
		dir  procDir
		want string
	}{
		{"absolute", x("/bin/cat"), "/bin/sh", nil, "/", dir, "/bin/cat"},
		{"relative", x("./run.sh"), "", nil, "/opt/app", dir, "/opt/app/run.sh"},
		{"relative, directory unknown", x("./run.sh"), "", nil, "", nil, "./run.sh"},
		{"nothing read", x(""), "", nil, "", dir, "/usr/bin/real"},
		{"cut off", &execRecord{exe: "/very/long", exeCut: true}, "", nil, "", dir, "/usr/bin/real"},
		{"itself", x("/proc/self/exe"), "/usr/bin/runc", nil, "", nil, "/usr/bin/runc"},
		{"runc re-executes a sealed copy", x("/proc/self/fd/7"), "/usr/bin/runc", []string{"runc", "init"}, "", dir, "/usr/bin/runc"},
		{"crun re-executes a sealed copy", x("/dev/fd/4"), "/usr/bin/crun", []string{"crun", "exec"}, "", dir, "/usr/bin/crun"},
		{"descriptor, not a runtime", x("/dev/fd/4"), "/usr/bin/python3", []string{"python3", "init"}, "", fakeDir{"exe": "/memfd:x (deleted)"}, "/memfd:x"},
		{"descriptor, process gone", x("/dev/fd/4"), "/usr/bin/python3", nil, "", nil, "/dev/fd/4"},
	} {
		if got := program(c.x, c.prev, c.args, c.cwd, c.dir); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

func TestContainerExec(t *testing.T) {
	const host, inner = 4026531836, 4026532999
	for _, c := range []struct {
		name            string
		cgroup          string
		own, parent, ns uint32
		wantID          string
		injected        *bool
	}{
		{"docker exec", "docker-" + hexA + ".scope", inner, host, 57, hexA, event.Ptr(true)},
		{"container start", "cri-containerd-" + hexA + ".scope", inner, host, 1, hexA, event.Ptr(false)},
		{"child inside", hexA, inner, inner, 58, hexA, event.Ptr(false)},
		{"namespaces unreadable", hexA, 0, 0, 0, hexA, nil},
	} {
		p := mustDecode(t, testDecoder(nil), execRaw("/bin/sh", "sh", "-c", "id").str(offCgroup, c.cgroup).namespaces(c.own, c.parent, c.ns)).Proc
		if p.Container == nil || p.Container.ID != c.wantID || !reflect.DeepEqual(p.Container.Injected, c.injected) {
			t.Errorf("%s: %+v", c.name, p.Container)
		}
	}
	p := mustDecode(t, testDecoder(nil), execRaw("/bin/sh", "sh").str(offCgroup, "session-3.scope").namespaces(host, host, 4101)).Proc
	if p.Container != nil {
		t.Errorf("host process: %+v", p.Container)
	}
}

// With "docker exec", runc forks twice and renames itself before it starts the
// command. Until then the children must keep the name of the runtime, which the
// engine treats as the edge of a session.
func TestRuntimeChildrenKeepTheirProgram(t *testing.T) {
	d := testDecoder(nil)
	mustDecode(t, d, execRaw("/usr/bin/runc", "runc", "exec", "web").proc(100, 90, 1e9, 5e8))
	child := mustDecode(t, d, newRaw(recFork, headerSize).proc(101, 100, 2e9, 1e9).str(offComm, "runc"))
	if child.Proc.Exe != "/usr/bin/runc" {
		t.Fatalf("fork: exe %q", child.Proc.Exe)
	}
	if p := mustDecode(t, d, execRaw("/proc/self/exe", "runc", "init").proc(101, 100, 2e9, 1e9)).Proc; p.Exe != "/usr/bin/runc" {
		t.Fatalf("runc init: exe %q", p.Exe)
	}
	if p := mustDecode(t, d, newRaw(recFork, headerSize).proc(102, 101, 3e9, 2e9).str(offComm, "runc:[1:CHILD]")).Proc; p.Name() != "runc" {
		t.Fatalf("second child: name %q", p.Name())
	}
	p := mustDecode(t, d, execRaw("/bin/sh", "sh", "-c", "id").proc(102, 101, 3e9, 2e9).str(offCgroup, "docker-"+hexA+".scope").namespaces(2, 1, 40)).Proc
	if p.Exe != "/bin/sh" || p.Container == nil || !*p.Container.Injected {
		t.Fatalf("command: %q %+v", p.Exe, p.Container)
	}
	// Its own children inherit the container and are not injected.
	if p := mustDecode(t, d, newRaw(recFork, headerSize).proc(103, 102, 4e9, 3e9)).Proc; p.Container == nil || p.Container.ID != hexA || p.Container.Injected != nil {
		t.Fatalf("child of the command: %+v", p.Container)
	}
}

func TestCgroupCache(t *testing.T) {
	proc := fakeProc{4101: {"stat": stat400, "cgroup": "0::/system.slice/docker-" + hexA + ".scope/app.service\n"}}
	d := testDecoder(proc)
	first := execRaw("/bin/sh", "sh").str(offCgroup, "app.service").u64(offCgroupID, 77)
	if p := mustDecode(t, d, first).Proc; p.Container == nil || p.Container.ID != hexA {
		t.Fatalf("from /proc: %+v", p.Container)
	}
	delete(proc, 4101)
	short := execRaw("/bin/id", "id").str(offCgroup, "app.service").u64(offCgroupID, 77).proc(5000, 90, 45e8, 1)
	if p := mustDecode(t, d, short).Proc; p.Container == nil || p.Container.ID != hexA {
		t.Errorf("short-lived process in a known cgroup: %+v", p.Container)
	}

	// On a cgroup v1 host every container has the same v2 ID. Nothing may be
	// remembered under it.
	proc[4101] = map[string]string{"stat": stat400, "cgroup": "12:pids:/docker/" + hexA + "\n0::/\n"}
	d = testDecoder(proc)
	mustDecode(t, d, execRaw("/bin/sh", "sh").u64(offCgroupID, 1))
	if p := mustDecode(t, d, execRaw("/bin/id", "id").u64(offCgroupID, 1).proc(5000, 90, 45e8, 1)).Proc; p.Container != nil {
		t.Errorf("a host process was put into a container: %+v", p.Container)
	}
}

func TestExit(t *testing.T) {
	d := testDecoder(nil)
	for _, c := range []struct {
		status       int32
		code, signal int
	}{{0, 0, 0}, {124 << 8, 124, 0}, {255 << 8, 255, 0}, {9, 0, 9}, {11 | 0x80, 0, 11}} {
		ev := mustDecode(t, d, pairRaw(recExit, 0, c.status))
		if ev.Kind != event.KindExit || ev.Exit.Code != c.code || ev.Exit.Signal != c.signal {
			t.Errorf("status %#x: %+v", c.status, ev.Exit)
		}
	}
	if len(d.procsKnown) != 0 {
		t.Error("exited process is still remembered")
	}
}

func TestConnect(t *testing.T) {
	d := testDecoder(nil)
	d.model = func(a netip.Addr) string {
		return map[string]string{"198.51.100.7": "api.example.com"}[a.String()]
	}
	mustDecode(t, d, execRaw("/usr/bin/curl", "curl"))
	v4 := newRaw(recConnect, connectSize).u16(offFamily, familyIPv4)
	copy(v4[offAddr:], []byte{198, 51, 100, 7})
	copy(v4[offPort:], []byte{0x01, 0xbb})
	ev := mustDecode(t, d, v4)
	if want := (event.Net{Proto: "tcp", DstIP: "198.51.100.7", DstPort: 443, Domain: "api.example.com"}); *ev.Net != want {
		t.Errorf("got %+v, want %+v", *ev.Net, want)
	}
	if ev.Proc.Exe != "/usr/bin/curl" {
		t.Errorf("exe %q", ev.Proc.Exe)
	}
	v6 := newRaw(recConnect, connectSize).u16(offFamily, familyIPv6)
	a := netip.MustParseAddr("2001:db8::9").As16()
	copy(v6[offAddr:], a[:])
	copy(v6[offPort:], []byte{0x1f, 0x90})
	if n := mustDecode(t, d, v6).Net; n.DstIP != "2001:db8::9" || n.DstPort != 8080 || n.Domain != "" {
		t.Errorf("IPv6: %+v", n)
	}
	a = netip.MustParseAddr("::ffff:192.0.2.5").As16()
	copy(v6[offAddr:], a[:])
	if n := mustDecode(t, d, v6).Net; n.DstIP != "192.0.2.5" {
		t.Errorf("mapped address: %+v", n)
	}
}

func TestOOMAdjPrevious(t *testing.T) {
	d := testDecoder(nil)
	// Nothing is known about the process yet: "unknown" is not zero.
	if ev := mustDecode(t, d, pairRaw(recOOMAdj, 4101, 1).u16(offOOMAdj, 1)); ev.OOMAdj.Previous != nil {
		t.Errorf("previous value made up: %d", *ev.OOMAdj.Previous)
	}
	mustDecode(t, d, execRaw("/bin/sh", "sh", "-c", "x").u16(offOOMAdj, 500))
	// The kernel fills the header after the change, so it already has 501.
	ev := mustDecode(t, d, pairRaw(recOOMAdj, 4101, 501).u16(offOOMAdj, 501))
	if o := ev.OOMAdj; o.TargetPID != 4101 || o.Value != 501 || o.Previous == nil || *o.Previous != 500 {
		t.Errorf("own change: %+v", o)
	}
	// A child inherits the value, and somebody else changes it.
	mustDecode(t, d, newRaw(recFork, headerSize).proc(4200, 4101, 45e8, 4e9).u16(offOOMAdj, 501))
	ev = mustDecode(t, d, pairRaw(recOOMAdj, 4200, -1000).proc(9, 1, 1, 1))
	if o := ev.OOMAdj; o.TargetPID != 4200 || o.Value != -1000 || o.Previous == nil || *o.Previous != 501 {
		t.Errorf("change of another process: %+v", o)
	}
	ev = mustDecode(t, d, pairRaw(recOOMAdj, 4200, 0).proc(9, 1, 1, 1))
	if *ev.OOMAdj.Previous != -1000 {
		t.Errorf("second change: previous %d", *ev.OOMAdj.Previous)
	}
}

func TestSignalSandboxSweep(t *testing.T) {
	d := testDecoder(nil)
	if ev := mustDecode(t, d, pairRaw(recSignal, 77, 9)); ev.Kind != event.KindSignal || *ev.Signal != (event.Signal{Number: 9, TargetPID: 77}) {
		t.Errorf("signal: %+v", ev.Signal)
	}
	if ev := mustDecode(t, d, pairRaw(recLandlock, 0, 0)); ev.Kind != event.KindSandbox || ev.Sandbox.Mechanism != "landlock" {
		t.Errorf("sandbox: %+v", ev.Sandbox)
	}
	if ev := mustDecode(t, d, pairRaw(recSweep, 1, 32)); ev.Kind != event.KindSweep || *ev.Sweep != (event.Sweep{File: "environ", Targets: 32}) {
		t.Errorf("sweep: %+v", ev.Sweep)
	}
	for _, b := range []raw{pairRaw(recSweep, 0, 32), pairRaw(recSweep, 5, 32), pairRaw(recSweep, 1, 0)} {
		if _, ok, _ := d.decode(b); ok {
			t.Error("a sweep without a file or a count was accepted")
		}
	}
}

func TestFileEvents(t *testing.T) {
	const creat, wronly, rdwr = 0o100, 1, 2
	proc := fakeProc{4101: {"stat": stat400, "cwd": "/var/www/html", "fd/5": "/root/.aws"}}
	for _, c := range []struct {
		name  string
		rec   raw
		procs procSource
		want  *event.File // nil: not wanted
	}{
		{"secret read", pathRaw(recOpen, "/etc/shadow", 0, 0), nil, &event.File{Path: "/etc/shadow"}},
		{"detour", pathRaw(recOpen, "/etc//ssl/../shadow", 0, 0), nil, &event.File{Path: "/etc/shadow"}},
		{"secret written", pathRaw(recOpen, "/root/.ssh/authorized_keys", wronly|creat, 0), nil, &event.File{Path: "/root/.ssh/authorized_keys", Write: true, Create: true}},
		{"known_hosts passes the kernel filter only", pathRaw(recOpen, "/root/.ssh/known_hosts", 0, 0), nil, nil},
		{"new file in /tmp", pathRaw(recOpen, "/tmp/r_0011aabb.txt", rdwr|creat, 0), nil, &event.File{Path: "/tmp/r_0011aabb.txt", Write: true, Create: true}},
		{"escape from /tmp", pathRaw(recOpen, "/tmp/../etc/motd", wronly|creat, 0), nil, nil},
		{"plain read in /tmp", pathRaw(recOpen, "/tmp/r_0011aabb.txt", 0, 0), nil, nil},
		{"relative", pathRaw(recOpen, ".env", 0, 0), proc, &event.File{Path: "/var/www/html/.env"}},
		{"relative to a descriptor", pathRaw(recOpen, "credentials", 0, 0).u32(offDirFD, 5), proc, &event.File{Path: "/root/.aws/credentials"}},
		{"relative, process gone", pathRaw(recOpen, ".env", 0, 0), nil, &event.File{Path: "./.env"}},
		{"empty", pathRaw(recOpen, "", 0, 0), nil, nil},
		{"setuid", pathRaw(recChmod, "/var/tmp/.r", 0, 0o4755), nil, &event.File{Path: "/var/tmp/.r", Mode: 0o4755}},
		{"removed script", pathRaw(recUnlink, "/var/tmp/.x/c_1.sh", 0, 0), nil, &event.File{Path: "/var/tmp/.x/c_1.sh"}},
		{"removed elsewhere", pathRaw(recUnlink, "/var/tmp/../lib/x", 0, 0), nil, nil},
	} {
		ev, ok, err := testDecoder(c.procs).decode(c.rec)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if ok != (c.want != nil) {
			t.Errorf("%s: reported=%v (%+v)", c.name, ok, ev.File)
			continue
		}
		if ok && *ev.File != *c.want {
			t.Errorf("%s: got %+v, want %+v", c.name, *ev.File, *c.want)
		}
	}
}

func TestStartTimeSurvivesClockStep(t *testing.T) {
	offset := time.Duration(bootedAt.UnixNano())
	clock, _ := newBootClock(func() (time.Duration, bool) { return offset, true })
	d := newDecoder(catalog.Default(), event.Host{Name: "web-1"}, clock, nil, nil)
	before := mustDecode(t, d, newRaw(recFork, headerSize))
	offset += time.Hour // somebody sets the clock
	after := mustDecode(t, d, pairRaw(recExit, 0, 0).u64(offTime, uint64(3*time.Minute)))
	if !after.Proc.Start.Equal(before.Proc.Start) {
		t.Errorf("the identity of the process moved from %v to %v", before.Proc.Start, after.Proc.Start)
	}
	if want := bootedAt.Add(time.Hour + 3*time.Minute); !after.Time.Equal(want) {
		t.Errorf("time %v, want %v", after.Time, want)
	}
}

func TestMemoryIsBounded(t *testing.T) {
	d := testDecoder(nil)
	b := newRaw(recFork, headerSize)
	c := execRaw("/bin/sh", "sh").str(offCgroup, hexA)
	for i := range uint32(maxKnown + 5000) {
		if _, _, err := d.decode(b.u32(offPID, i+1)); err != nil {
			t.Fatal(err)
		}
	}
	for i := range uint64(maxCgroups + 500) {
		if _, _, err := d.decode(c.u64(offCgroupID, i)); err != nil {
			t.Fatal(err)
		}
	}
	if len(d.procsKnown) > maxKnown || len(d.cgroups) > maxCgroups {
		t.Errorf("%d processes and %d cgroups", len(d.procsKnown), len(d.cgroups))
	}
}
