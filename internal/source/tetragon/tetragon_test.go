package tetragon

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/theHabesa1/syscadence/internal/event"
	"github.com/theHabesa1/syscadence/internal/source"
)

const node = "web-01.example.com"

func execID(pid, ktime int) string {
	return base64.StdEncoding.EncodeToString(fmt.Appendf(nil, "%s:%d:%d", node, ktime, pid))
}

func readSample(t *testing.T) []event.Event {
	t.Helper()
	data, err := os.ReadFile("testdata/session.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	var out []event.Event
	err = source.Read(context.Background(), bytes.NewReader(data), New(),
		func(e event.Event) { out = append(out, e) },
		func(line int, err error) { t.Errorf("line %d: %v", line, err) })
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestSample(t *testing.T) {
	events := readSample(t)
	var kinds []event.Kind
	for i := range events {
		if err := events[i].Validate(); err != nil {
			t.Errorf("event %d: %v", i, err)
		}
		if events[i].Host.Name != node || events[i].Sensor != Sensor || events[i].Host.OS != "linux" {
			t.Errorf("event %d: host %+v, sensor %q", i, events[i].Host, events[i].Sensor)
		}
		kinds = append(kinds, events[i].Kind)
	}
	want := []event.Kind{
		event.KindExec, event.KindExec, event.KindExec, event.KindConnect, event.KindExit, event.KindExit,
		event.KindExec, event.KindSandbox, event.KindExec, event.KindOpen, event.KindOpen, event.KindChmod,
		event.KindUnlink, event.KindSignal, event.KindOOMAdj, event.KindExit,
	}
	if !slices.Equal(kinds, want) {
		t.Fatalf("kinds\n got %v\nwant %v", kinds, want)
	}

	sh := events[1].Proc
	if want := []string{"/bin/sh", "-c", "nmap -sV 192.0.2.10 2>&1 | head -n 40"}; !slices.Equal(sh.Argv, want) {
		t.Errorf("argv %q", sh.Argv)
	}
	if sh.PID != 4101 || sh.PPID != 4000 || sh.UniqueID != execID(4101, 300) || sh.ParentUniqueID != execID(4000, 200) {
		t.Errorf("identity: %+v", sh)
	}
	if sh.UID == nil || *sh.UID != 10001 || sh.EUID == nil || *sh.EUID != 10001 || sh.Cwd != "/workspace" {
		t.Errorf("credentials or cwd: %+v", sh)
	}
	if sh.TTY != nil || sh.Stdio != nil {
		t.Errorf("tty and stdio are not known to Tetragon: %v %v", sh.TTY, sh.Stdio)
	}
	if sh.Parent == nil || sh.Parent.Name() != "python3" || sh.Parent.Parent == nil || sh.Parent.Parent.PID != 3900 {
		t.Errorf("parents: %+v", sh.Parent)
	}
	c := sh.Container
	if c == nil || c.ID != "4b1f7c2d9e3a5f60718293a4b5c6d7e" || c.Pod != "lab/worker-0" || c.Image != "registry.example.com/worker:1" {
		t.Fatalf("container: %+v", c)
	}
	if c.Injected == nil || *c.Injected {
		t.Errorf("a child of the container's own init is not injected: %v", c.Injected)
	}

	if n := events[3].Net; *n != (event.Net{Proto: "tcp", DstIP: "192.0.2.10", DstPort: 443}) {
		t.Errorf("net: %+v", n)
	}
	if x := events[4].Exit; *x != (event.Exit{Code: 1}) {
		t.Errorf("exit with a status: %+v", x)
	}
	if x := events[5].Exit; *x != (event.Exit{}) {
		t.Errorf("a missing status means zero: %+v", x)
	}
	if x := events[15].Exit; *x != (event.Exit{Signal: 9}) {
		t.Errorf("exit by signal: %+v", x)
	}
	if f := events[9].File; *f != (event.File{Path: "/etc/shadow"}) {
		t.Errorf("read: %+v", f)
	}
	if f := events[10].File; !f.Write || !f.Create {
		t.Errorf("create: %+v", f)
	}
	if f := events[11].File; f.Path != "/var/tmp/x/sh" || f.Mode != 0o4755 {
		t.Errorf("chmod: %+v", f)
	}
	if f := events[12].File; f.Path != "/tmp/c_19ab.txt" {
		t.Errorf("unlink: %+v", f)
	}
	if s := events[13].Signal; *s != (event.Signal{Number: 9, TargetPID: 4101}) {
		t.Errorf("signal: %+v", s)
	}
	if o := events[14].OOMAdj; o.TargetPID != 4200 || o.Value != 1 || o.Previous != nil {
		t.Errorf("oom: %+v", o)
	}
}

// Tetragon gives each execve a new exec_id and names the previous program as
// the parent. The decoder must report one process with its real parent.
func TestSamePIDKeepsItsIdentity(t *testing.T) {
	events := readSample(t)
	wrap, bash := events[6].Proc, events[8].Proc
	if wrap.UniqueID != bash.UniqueID || bash.UniqueID != execID(4200, 400) {
		t.Errorf("identity changed from %q to %q", wrap.UniqueID, bash.UniqueID)
	}
	if bash.PPID != 4000 || bash.ParentUniqueID != execID(4000, 200) {
		t.Errorf("parent of the second program: %d %q", bash.PPID, bash.ParentUniqueID)
	}
	if !bash.Start.Equal(wrap.Start) {
		t.Errorf("start moved from %v to %v", wrap.Start, bash.Start)
	}
	if want := `echo "a b" > out.txt; id`; bash.Argv[2] != want {
		t.Errorf("command text %q, want %q", bash.Argv[2], want)
	}
	for i, e := range events[9:] {
		if e.Proc.UniqueID != bash.UniqueID {
			t.Errorf("event %d after the exec has identity %q", i+9, e.Proc.UniqueID)
		}
	}
}

// line builds one record. Values in proc override the defaults.
func line(t *testing.T, kind string, proc, parent map[string]any, extra map[string]any) []byte {
	t.Helper()
	fill := func(p map[string]any) map[string]any {
		out := map[string]any{"binary": "/bin/sh", "flags": "execve clone", "uid": 0, "start_time": "2026-11-03T09:00:00Z"}
		for k, v := range p {
			out[k] = v
		}
		return out
	}
	body := map[string]any{"process": fill(proc)}
	if parent != nil {
		body["parent"] = fill(parent)
	}
	for k, v := range extra {
		body[k] = v
	}
	b, err := json.Marshal(map[string]any{kind: body, "node_name": node, "time": "2026-11-03T09:00:01.5Z"})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func decodeOne(t *testing.T, d source.Decoder, b []byte) event.Event {
	t.Helper()
	ev, err := d.Decode(b)
	if err != nil {
		t.Fatalf("%s: %v", b, err)
	}
	if len(ev) != 1 {
		t.Fatalf("%s: got %d events, want 1", b, len(ev))
	}
	return ev[0]
}

// The decoder can start after the first exec of a PID was logged. The inline
// parent then still names the earlier program.
func TestSamePIDWithoutHistory(t *testing.T) {
	d := New()
	e := decodeOne(t, d, line(t, "process_exec",
		map[string]any{"pid": 50, "exec_id": execID(50, 9), "parent_exec_id": execID(50, 8), "flags": "execve"},
		map[string]any{"pid": 50, "exec_id": execID(50, 8), "parent_exec_id": execID(7, 1), "start_time": "2026-11-03T08:00:00Z"}, nil))
	p := e.Proc
	if p.UniqueID != execID(50, 8) || p.PPID != 7 || p.ParentUniqueID != execID(7, 1) || p.Start.Hour() != 8 {
		t.Errorf("got %+v", p)
	}
	if p.Parent != nil {
		t.Errorf("the earlier program was reported as the parent: %+v", p.Parent)
	}
	// Its child must point at the same identity.
	child := decodeOne(t, d, line(t, "process_exec",
		map[string]any{"pid": 51, "exec_id": execID(51, 10), "parent_exec_id": execID(50, 9)},
		map[string]any{"pid": 50, "exec_id": execID(50, 9), "parent_exec_id": execID(50, 8)}, nil)).Proc
	if child.ParentUniqueID != p.UniqueID || child.Parent == nil || child.Parent.UniqueID != p.UniqueID {
		t.Errorf("child points at %q, want %q", child.ParentUniqueID, p.UniqueID)
	}
}

// Rust and Python restrict a child between fork and execve.
func TestActionBeforeFirstExec(t *testing.T) {
	d := New()
	parent := map[string]any{"pid": 60, "exec_id": execID(60, 1), "parent_exec_id": execID(1, 0)}
	box := decodeOne(t, d, line(t, "process_kprobe",
		map[string]any{"pid": 61, "exec_id": execID(61, 2), "parent_exec_id": execID(60, 1), "flags": "clone"}, parent,
		map[string]any{"function_name": "__arm64_sys_landlock_restrict_self", "return": map[string]any{"int_arg": 0}}))
	if box.Kind != event.KindSandbox || box.Sandbox.Mechanism != "landlock" {
		t.Fatalf("got %+v", box)
	}
	sh := decodeOne(t, d, line(t, "process_exec",
		map[string]any{"pid": 61, "exec_id": execID(61, 3), "parent_exec_id": execID(60, 1)}, parent, nil))
	if sh.Proc.UniqueID != box.Proc.UniqueID {
		t.Errorf("exec has identity %q, the sandbox call had %q", sh.Proc.UniqueID, box.Proc.UniqueID)
	}
	// The same PID, used again by another parent, is another process.
	other := decodeOne(t, d, line(t, "process_exec",
		map[string]any{"pid": 61, "exec_id": execID(61, 99), "parent_exec_id": execID(70, 1)}, nil, nil))
	if other.Proc.UniqueID == box.Proc.UniqueID {
		t.Error("a reused PID kept the old identity")
	}
}

func TestInjected(t *testing.T) {
	yes, no := event.Ptr(true), event.Ptr(false)
	tests := map[string]struct {
		proc, parent map[string]any
		want         *bool
	}{
		"below the container's init": {map[string]any{"docker": "c1", "in_init_tree": true}, map[string]any{"docker": "c1"}, no},
		"started from outside":       {map[string]any{"docker": "c1", "in_init_tree": false}, map[string]any{"binary": "/usr/bin/runc"}, yes},
		"by the runtime's init":      {map[string]any{"docker": "c1", "in_init_tree": false}, map[string]any{"docker": "c1", "binary": "/proc/self/exe", "arguments": "init"}, yes},
		"child of an injected shell": {map[string]any{"docker": "c1", "in_init_tree": false}, map[string]any{"docker": "c1"}, no},
		"parent unknown":             {map[string]any{"docker": "c1", "in_init_tree": false}, nil, nil},
		"flag missing":               {map[string]any{"docker": "c1"}, map[string]any{}, nil},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			tt.proc["pid"], tt.proc["exec_id"], tt.proc["parent_exec_id"] = 9, execID(9, 9), execID(8, 8)
			if tt.parent != nil {
				tt.parent["pid"], tt.parent["exec_id"], tt.parent["parent_exec_id"] = 8, execID(8, 8), execID(1, 0)
			}
			c := decodeOne(t, New(), line(t, "process_exec", tt.proc, tt.parent, nil)).Proc.Container
			if !reflect.DeepEqual(c.Injected, tt.want) {
				t.Errorf("injected = %s, want %s", show(c.Injected), show(tt.want))
			}
		})
	}
	// On the host there is no container at all.
	if c := decodeOne(t, New(), line(t, "process_exec", map[string]any{"pid": 9, "in_init_tree": false}, nil, nil)).Proc.Container; c != nil {
		t.Errorf("host process has a container: %+v", c)
	}
}

func show(b *bool) string {
	if b == nil {
		return "unknown"
	}
	return fmt.Sprint(*b)
}

func TestSetsidIsInherited(t *testing.T) {
	d := New()
	leader := map[string]any{"pid": 80, "exec_id": execID(80, 1), "parent_exec_id": execID(1, 0)}
	if ev, err := d.Decode(line(t, "process_kprobe", leader, nil,
		map[string]any{"function_name": "__x64_sys_setsid", "return": map[string]any{"int_arg": 80}})); err != nil || len(ev) != 0 {
		t.Fatalf("setsid: %v %v", ev, err)
	}
	child := decodeOne(t, d, line(t, "process_exec",
		map[string]any{"pid": 81, "exec_id": execID(81, 2), "parent_exec_id": execID(80, 1)}, leader, nil)).Proc
	if child.SID != 80 || child.Parent.SID != 80 {
		t.Errorf("sid %d, parent sid %d, want 80", child.SID, child.Parent.SID)
	}
	// Without a setsid call the session is unknown, not zero or the PID.
	if p := decodeOne(t, New(), line(t, "process_exec", leader, nil, nil)).Proc; p.SID != 0 {
		t.Errorf("invented session id %d", p.SID)
	}
}

func TestHooks(t *testing.T) {
	arg := func(kind string, v any) map[string]any { return map[string]any{kind: v} }
	sockaddr := func(addr string, port int) map[string]any {
		return arg("sockaddr_arg", map[string]any{"family": "AF_INET6", "addr": addr, "port": port})
	}
	tests := map[string]struct {
		fn   string
		args []map[string]any
		ret  any
		want string // JSON of the detail, or "" when no event is expected
	}{
		"ipv6":                 {"security_socket_connect", []map[string]any{sockaddr("2001:db8::5", 53)}, nil, `{"dst_ip":"2001:db8::5","dst_port":53}`},
		"mapped ipv4":          {"security_socket_connect", []map[string]any{sockaddr("::ffff:192.0.2.7", 80)}, nil, `{"dst_ip":"192.0.2.7","dst_port":80}`},
		"unix socket":          {"security_socket_connect", []map[string]any{arg("sockaddr_arg", map[string]any{"family": "AF_UNIX"})}, nil, ""},
		"tcp_connect":          {"tcp_connect", []map[string]any{arg("sock_arg", map[string]any{"protocol": "IPPROTO_TCP", "daddr": "198.51.100.4", "dport": 8443})}, nil, `{"proto":"tcp","dst_ip":"198.51.100.4","dst_port":8443}`},
		"open without flags":   {"security_file_open", []map[string]any{arg("file_arg", map[string]any{"path": "/etc/shadow"})}, nil, `{"path":"/etc/shadow"}`},
		"lsm open":             {"file_open", []map[string]any{arg("file_arg", map[string]any{"path": "/etc/shadow"})}, nil, `{"path":"/etc/shadow"}`},
		"open without a path":  {"security_file_open", []map[string]any{arg("int_arg", 0)}, nil, ""},
		"write permission":     {"security_file_permission", []map[string]any{arg("file_arg", map[string]any{"path": "/etc/passwd"}), arg("int_arg", 2)}, nil, `{"path":"/etc/passwd","write":true}`},
		"denied landlock":      {"__x64_sys_landlock_restrict_self", nil, arg("int_arg", -1), ""},
		"signal zero":          {"security_task_kill", []map[string]any{arg("int_arg", 10), arg("int_arg", 0)}, nil, ""},
		"remove a directory":   {"__x64_sys_unlinkat", []map[string]any{arg("int_arg", -100), arg("string_arg", "/tmp/d"), arg("int_arg", 512)}, nil, ""},
		"relative unlink":      {"__x64_sys_unlinkat", []map[string]any{arg("int_arg", -100), arg("string_arg", "a.sh"), arg("int_arg", 0)}, nil, `{"path":"/srv/a.sh"}`},
		"relative to a handle": {"__x64_sys_unlinkat", []map[string]any{arg("int_arg", 5), arg("string_arg", "a.sh"), arg("int_arg", 0)}, nil, ""},
		"unknown hook":         {"fd_install", []map[string]any{arg("int_arg", 5)}, nil, ""},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			extra := map[string]any{"function_name": tt.fn, "args": tt.args}
			if tt.ret != nil {
				extra["return"] = tt.ret
			}
			ev, err := New().Decode(line(t, "process_kprobe", map[string]any{"pid": 5, "cwd": "/srv"}, nil, extra))
			if err != nil {
				t.Fatal(err)
			}
			if tt.want == "" {
				if len(ev) != 0 {
					t.Errorf("got %+v, want no event", ev)
				}
				return
			}
			if len(ev) != 1 {
				t.Fatalf("got %d events", len(ev))
			}
			var detail any = ev[0].File
			if ev[0].Net != nil {
				detail = ev[0].Net
			}
			if got, _ := json.Marshal(detail); string(got) != tt.want {
				t.Errorf("got %s, want %s", got, tt.want)
			}
		})
	}
}

func TestEnvironmentIsFiltered(t *testing.T) {
	env := []map[string]string{{"Key": "AWS_SECRET_ACCESS_KEY", "Value": "made-up"}, {"Key": "CLAUDECODE", "Value": "1"}}
	p := decodeOne(t, New(), line(t, "process_exec", map[string]any{"pid": 5, "environment_variables": env}, nil, nil)).Proc
	if !reflect.DeepEqual(p.EnvTags, map[string]string{"CLAUDECODE": "1"}) {
		t.Errorf("env tags %v", p.EnvTags)
	}
}

func TestUnknownUser(t *testing.T) {
	p := decodeOne(t, New(), line(t, "process_exec", map[string]any{"pid": 5, "uid": 4294967295}, nil, nil)).Proc
	if p.UID != nil {
		t.Errorf("4294967295 means no user, got uid %d", *p.UID)
	}
}

func TestMalformed(t *testing.T) {
	tests := map[string]string{
		"empty object":   `{}`,
		"not JSON":       `process sh -c secret-value`,
		"an array":       `[1,2]`,
		"no process":     `{"process_exec":{},"node_name":"n","time":"2026-11-03T09:00:00Z"}`,
		"no pid":         `{"process_exec":{"process":{"binary":"/bin/sh"}},"node_name":"n","time":"2026-11-03T09:00:00Z"}`,
		"no time":        `{"process_exec":{"process":{"pid":1}},"node_name":"n"}`,
		"bad time":       `{"process_exec":{"process":{"pid":1}},"time":"yesterday"}`,
		"pid is a text":  `{"process_exec":{"process":{"pid":"secret-value"}},"time":"2026-11-03T09:00:00Z"}`,
		"args is a text": `{"process_kprobe":{"process":{"pid":1},"args":"secret-value"},"time":"2026-11-03T09:00:00Z"}`,
		"cut line":       `{"process_exec":{"process":{"pid":1,"arguments":"secret-value`,
	}
	for name, text := range tests {
		t.Run(name, func(t *testing.T) {
			ev, err := New().Decode([]byte(text))
			if err == nil {
				t.Fatalf("no error, events %+v", ev)
			}
			if strings.Contains(err.Error(), "secret-value") {
				t.Errorf("the error repeats the input: %v", err)
			}
		})
	}
}

func TestStateIsBounded(t *testing.T) {
	d := New().(*decoder)
	d.images = newImages(100)
	for i := range 6000 {
		p := map[string]any{"pid": i + 2, "exec_id": execID(i+2, i), "parent_exec_id": execID(1, 0), "flags": "clone"}
		decodeOne(t, d, line(t, "process_kprobe", p, nil, map[string]any{
			"function_name": "security_file_open", "args": []any{map[string]any{"file_arg": map[string]any{"path": "/x"}}},
		}))
	}
	if n := len(d.images.byID); n > 100 || d.images.order.Len() != n {
		t.Errorf("%d images, %d in the list", n, d.images.order.Len())
	}
	if len(d.forks) > maxForks {
		t.Errorf("%d forks", len(d.forks))
	}
}

func FuzzDecode(f *testing.F) {
	data, err := os.ReadFile("testdata/session.jsonl")
	if err != nil {
		f.Fatal(err)
	}
	for l := range bytes.Lines(data) {
		f.Add(l)
	}
	f.Add([]byte(`{"process_exec":{"process":{"pid":1,"exec_id":"YTpiOjE=","parent_exec_id":"YTpiOjE=","arguments":"\"\" \" \""}},"time":"2026-11-03T09:00:00Z"}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		d := New()
		for range 2 { // the second pass meets the state of the first
			events, err := d.Decode(b)
			if err != nil {
				continue
			}
			for i := range events {
				if err := events[i].Validate(); err != nil {
					t.Errorf("invalid event: %v", err)
				}
				if events[i].Time.Equal(time.Time{}) {
					t.Error("event without a time")
				}
			}
		}
	})
}
