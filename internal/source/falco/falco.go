// Package falco decodes the JSON output of the telemetry rules in deploy/falco.
//
// Falco prints one JSON object per match when json_output is on. Its
// "output_fields" object holds exactly the fields that the rule names in its
// output, under their Falco names, so the decoder depends on our rules. A record
// without proc.pid and evt.type, such as one of an ordinary Falco rule, is
// ignored.
//
// Field names and their meaning follow Falco 0.45.2 with libs 0.26.1
// (userspace/engine/formats.cpp, userspace/libsinsp/sinsp_filtercheck_*.cpp). A
// field that does not apply to an event is null.
package falco

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/theHabesa1/syscadence/internal/catalog"
	"github.com/theHabesa1/syscadence/internal/event"
	"github.com/theHabesa1/syscadence/internal/source"
)

// Sensor is the value of event.Event.Sensor for decoded records.
const Sensor = "falco"

const (
	maxPath  = 4096
	maxField = 1024
	// invalidUID is what the kernel uses for "no user".
	invalidUID = 1<<32 - 1
)

// New returns a decoder for Falco's JSON output.
func New() source.Decoder { return &decoder{cat: catalog.Default()} }

type decoder struct{ cat *catalog.Catalog }

// Flush implements source.Decoder. The decoder holds nothing back.
func (*decoder) Flush() []event.Event { return nil }

// fields is the output_fields object of a record.
type fields map[string]json.RawMessage

// text returns a string field, or "" when it is missing, null or "<NA>".
func (f fields) text(name string) string {
	var s string
	if raw := f[name]; len(raw) == 0 || json.Unmarshal(raw, &s) != nil || s == "<NA>" {
		return ""
	}
	return s
}

// integer reads a number, or a string that holds one: event arguments are always
// printed as text. Going through float64 would lose digits of a timestamp.
func (f fields) integer(name string) (int64, bool) {
	v, err := strconv.ParseInt(strings.Trim(string(f[name]), `"`), 10, 64)
	return v, err == nil
}

func (f fields) pid(name string) uint32 {
	v, ok := f.integer(name)
	if !ok || v <= 0 || v > invalidUID {
		return 0
	}
	return uint32(v)
}

// timestamp reads nanoseconds since 1970.
func (f fields) timestamp(name string) time.Time {
	v, ok := f.integer(name)
	if !ok || v <= 0 {
		return time.Time{}
	}
	return time.Unix(0, v).UTC()
}

// Decode implements source.Decoder.
func (d *decoder) Decode(line []byte) ([]event.Event, error) {
	var r struct {
		Time     time.Time `json:"time"`
		Rule     string    `json:"rule"`
		Hostname string    `json:"hostname"`
		Fields   fields    `json:"output_fields"`
	}
	if err := json.Unmarshal(line, &r); err != nil {
		// The error of encoding/json can quote the input, which may hold a
		// password from a command line.
		return nil, errors.New("falco: the line is not a Falco JSON record")
	}
	if r.Rule == "" {
		return nil, errors.New("falco: record has no rule name")
	}
	kind := r.Fields.text("evt.type")
	pid := r.Fields.pid("proc.pid")
	if kind == "" || pid == 0 {
		return nil, nil // another rule, or a message of Falco itself
	}
	if r.Time.IsZero() {
		r.Time = r.Fields.timestamp("evt.time")
	}
	if r.Time.IsZero() {
		return nil, fmt.Errorf("falco: %s record has no time", clip(kind, 32))
	}
	e := event.Event{
		Time: r.Time.UTC(), Sensor: Sensor,
		Host: event.Host{Name: clip(r.Hostname, maxField), OS: "linux"},
		Proc: d.process(r.Fields, pid),
	}
	if !describe(&e, kind, r.Fields) {
		return nil, nil
	}
	return []event.Event{e}, nil
}

// describe sets the kind of e and its detail object. It reports whether the
// record is of interest.
func describe(e *event.Event, kind string, f fields) bool {
	switch kind {
	case "execve", "execveat":
		e.Kind = event.KindExec
	case "procexit":
		code, ok := f.integer("evt.arg.ret")
		if !ok {
			return false
		}
		e.Kind = event.KindExit
		e.Exit = &event.Exit{Code: int(code), Signal: signalNumber(f.text("evt.arg.sig"))}
	case "connect":
		ip, err := netip.ParseAddr(f.text("fd.sip"))
		if err != nil {
			return false
		}
		port, _ := f.integer("fd.sport")
		if port < 0 || port > 65535 {
			return false
		}
		e.Kind = event.KindConnect
		e.Net = &event.Net{DstIP: ip.Unmap().String(), DstPort: uint16(port)}
		switch p := f.text("fd.l4proto"); p {
		case "tcp", "udp", "raw":
			e.Net.Proto = p
		}
	case "open", "openat", "openat2", "creat":
		path := clip(f.text("fd.name"), maxPath)
		if path == "" {
			return false
		}
		e.Kind, e.File = event.KindOpen, &event.File{Path: path}
		for flag := range strings.SplitSeq(f.text("evt.arg.flags"), "|") {
			switch flag {
			case "O_WRONLY", "O_RDWR":
				e.File.Write = true
			case "O_CREAT", "O_TMPFILE", "O_F_CREATED":
				e.File.Create = true
			}
		}
		if kind == "creat" {
			e.File.Write, e.File.Create = true, true
		}
	case "unlink", "unlinkat":
		// The argument has another name in each of the two calls. Falco prints a
		// relative path as an absolute one.
		path := f.text("evt.arg.path")
		if path == "" {
			path = f.text("evt.arg.name")
		}
		if !strings.HasPrefix(path, "/") || strings.Contains(f.text("evt.arg.flags"), "AT_REMOVEDIR") {
			return false
		}
		e.Kind, e.File = event.KindUnlink, &event.File{Path: clip(path, maxPath)}
	case "chmod", "fchmod", "fchmodat":
		path := f.text("evt.arg.filename")
		if path == "" {
			path = f.text("fd.name") // fchmod works on an open file
		}
		mode, ok := parseMode(f.text("evt.arg.mode"))
		if path == "" || !ok {
			return false
		}
		e.Kind, e.File = event.KindChmod, &event.File{Path: clip(path, maxPath), Mode: mode}
	case "kill":
		number := signalNumber(f.text("evt.arg.sig"))
		if number == 0 {
			return false
		}
		e.Kind, e.Signal = event.KindSignal, &event.Signal{Number: number}
		// The argument is a PID in the namespace of the caller. Inside a
		// container that is not the host PID, so the target stays unknown (0).
		if e.Proc.Container == nil {
			e.Signal.TargetPID = f.pid("evt.rawarg.pid")
		}
	case "landlock_restrict_self":
		e.Kind, e.Sandbox = event.KindSandbox, &event.Sandbox{Mechanism: "landlock"}
	default:
		return false
	}
	return true
}

func (d *decoder) process(f fields, pid uint32) *event.Process {
	p := &event.Process{
		PID: pid, PPID: f.pid("proc.ppid"), Start: f.timestamp("proc.pid.ts"),
		Comm: clip(f.text("proc.name"), maxField), Exe: clip(f.text("proc.exepath"), maxPath),
		Cwd:  clip(f.text("proc.cwd"), maxPath),
		User: clip(f.text("user.name"), maxField),
	}
	p.Argv, p.ArgvTruncated = d.argv(f)
	if v, ok := f.integer("user.uid"); ok && v >= 0 && v < invalidUID {
		p.UID = event.Ptr(uint32(v))
	}
	if tty, ok := f.integer("proc.tty"); ok {
		p.TTY = event.Ptr(tty != 0)
	}
	p.Stdio = stdio(f)
	p.Container = container(f)
	p.SID = session(f, p)
	p.Parent = d.parents(f, p.PPID)
	return p
}

// session converts proc.sid. Falco reports it as seen from the PID namespace of
// the process: proc.is_sid_leader is defined as proc.sid == proc.vpid. On the
// host that is the real number. In a container only the leader can be translated.
func session(f fields, p *event.Process) uint32 {
	sid := f.pid("proc.sid")
	switch {
	case sid == 0:
		return 0
	case p.Container == nil:
		return sid
	case sid == f.pid("proc.vpid"):
		return p.PID
	}
	return 0
}

// stdio translates the type and the name of file descriptors 0 to 2.
func stdio(f fields) []string {
	out := make([]string, 3)
	known := false
	for i, fd := range []string{"stdin", "stdout", "stderr"} {
		out[i] = streamKind(f.text("proc."+fd+".type"), f.text("proc."+fd+".name"))
		known = known || out[i] != ""
	}
	if !known {
		return nil
	}
	return out
}

func streamKind(kind, name string) string {
	switch kind {
	case "pipe":
		return "pipe"
	case "unix", "ipv4", "ipv6":
		return "socket"
	case "file", "memfd":
		switch {
		case name == "/dev/null":
			return "null"
		case strings.HasPrefix(name, "/dev/pts/"), strings.HasPrefix(name, "/dev/tty"), name == "/dev/console":
			return "tty"
		case name == "":
			return "" // Falco knows a file but not which one: it can be a terminal
		}
		return "file"
	}
	return ""
}

func container(f fields) *event.Container {
	id := f.text("container.id")
	if id == "" || id == "host" {
		return nil
	}
	c := &event.Container{
		ID: clip(id, maxField), Name: clip(f.text("container.name"), maxField),
		Image: clip(f.text("container.image.repository"), maxField),
		Pod:   clip(f.text("k8s.pod.name"), maxField),
	}
	if tag := f.text("container.image.tag"); tag != "" && c.Image != "" {
		c.Image += ":" + clip(tag, 128)
	}
	if ns := f.text("k8s.ns.name"); ns != "" && c.Pod != "" {
		c.Pod = clip(ns, maxField) + "/" + c.Pod
	}
	// The first process of a container is started by the runtime as well, but it
	// has PID 1 inside. Anything else directly below a runtime came through
	// "docker exec" or "kubectl exec". Other parents prove nothing either way.
	switch vpid := f.pid("proc.vpid"); {
	case vpid == 1:
		c.Injected = event.Ptr(false)
	case vpid > 1 && isRuntime(f.text("proc.pname")):
		c.Injected = event.Ptr(true)
	}
	return c
}

// isRuntime recognises the names that container runtimes have while they start a
// process. comm is cut to 15 characters by the kernel.
func isRuntime(name string) bool {
	switch name {
	case "runc", "crun", "youki", "conmon", "containerd-shim":
		return true
	}
	return strings.HasPrefix(name, "runc:[")
}

const ancestorLevels = 4

// parents builds the chain above the process. Levels above the parent carry only
// a name, a PID and a path.
func (d *decoder) parents(f fields, ppid uint32) *event.Process {
	if ppid == 0 {
		return nil
	}
	parent := &event.Process{
		PID: ppid, Start: f.timestamp("proc.ppid.ts"),
		Comm: clip(f.text("proc.pname"), maxField), Exe: clip(f.text("proc.pexepath"), maxPath),
		Argv: d.splitJoined(f.text("proc.pcmdline")),
	}
	child := parent
	for level := 2; level <= ancestorLevels; level++ {
		n := "[" + strconv.Itoa(level) + "]"
		pid := f.pid("proc.apid" + n)
		if pid == 0 || pid == child.PID {
			break
		}
		next := &event.Process{PID: pid, Comm: clip(f.text("proc.aname"+n), maxField), Exe: clip(f.text("proc.aexepath"+n), maxPath)}
		child.PPID, child.Parent = pid, next
		child = next
	}
	return parent
}

// clip bounds a string that comes from the sensor.
func clip(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	return strings.ToValidUTF8(s[:limit], "")
}
