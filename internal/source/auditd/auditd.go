// Package auditd decodes Linux audit logs, one record per line, as written to
// /var/log/audit/audit.log.
//
// The kernel writes several records for one system call. They share a timestamp
// and a serial number, and records of different calls can be mixed. The decoder
// collects them and returns the event when the last one has arrived. That is
// PROCTITLE, or EOE, which not every log contains. If neither comes, the event is
// released two seconds later, or when too many are waiting. Events keep the order
// of their first records.
//
// Record formats follow kernel/auditsc.c and kernel/audit.c of Linux 7.0. System
// call numbers follow the tables of the same version.
//
// Audit records have no container, no start time and nothing about the standard
// streams. Those fields stay unknown.
package auditd

import (
	"container/list"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net/netip"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/theHabesa1/syscadence/internal/event"
	"github.com/theHabesa1/syscadence/internal/source"
)

// Sensor is the value of event.Event.Sensor for decoded records.
const Sensor = "auditd"

const (
	maxPending = 512
	maxWait    = 2 * time.Second
	maxPaths   = 32
	maxPath    = 4096
	maxField   = 1024
	// maxLine is far above what the kernel writes: about 9000 bytes per record.
	// Waiting records keep their line in memory.
	maxLine = 64 << 10
	unsetID = 1<<32 - 1
)

// New returns a decoder for audit logs.
func New() source.Decoder {
	return &decoder{pending: map[string]*list.Element{}, order: list.New()}
}

type decoder struct {
	pending map[string]*list.Element // of *call, by record id
	order   *list.List               // oldest first
	clock   time.Time                // the latest record time seen
}

// call is one system call whose records are still arriving.
type call struct {
	id       string
	node     string
	time     time.Time
	created  time.Time // decoder clock, not record time: a slow call is logged late
	syscall  map[string]string
	names    map[string]string // enriched names of the SYSCALL record
	args     *arguments
	cwd      string
	title    string
	sockaddr string
	how      string // openat2 flags
	target   uint32 // OBJ_PID
	paths    []pathRecord
	done     bool // the last record has arrived
}

type pathRecord struct{ name, nametype string }

// Decode implements source.Decoder.
func (d *decoder) Decode(line []byte) ([]event.Event, error) {
	if len(line) > maxLine {
		return nil, errors.New("auditd: the line is longer than any audit record")
	}
	r, err := parseRecord(string(line))
	if err != nil {
		return nil, err
	}
	if r.time.After(d.clock) {
		d.clock = r.time
	}
	el := d.pending[r.id]
	switch r.kind {
	case "SYSCALL", "EXECVE", "CWD", "PATH", "SOCKADDR", "OBJ_PID", "OPENAT2", "PROCTITLE", "EOE":
	default:
		el = nil // logins, service starts and other single records
	}
	if el == nil && r.kind == "SYSCALL" {
		// The kernel writes SYSCALL first. Without it the rest is useless.
		el = d.order.PushBack(&call{id: r.id, node: r.node, time: r.time, created: d.clock})
		d.pending[r.id] = el
	}
	if el != nil {
		c := el.Value.(*call)
		c.add(r)
		c.done = c.done || r.kind == "PROCTITLE" || r.kind == "EOE"
	}
	return d.release(nil), nil
}

// release returns the events that are ready, in the order in which the kernel
// started to log them. A finished call waits for earlier ones: a parent must be
// known before its child, or the process tree loses the link.
func (d *decoder) release(out []event.Event) []event.Event {
	for el := d.order.Front(); el != nil; el = d.order.Front() {
		c := el.Value.(*call)
		if !c.done && d.clock.Sub(c.created) <= maxWait && d.order.Len() <= maxPending {
			break
		}
		out = d.finish(out, el)
	}
	return out
}

// Flush implements source.Decoder. It returns what is still waiting for records.
func (d *decoder) Flush() []event.Event {
	var out []event.Event
	for el := d.order.Front(); el != nil; el = d.order.Front() {
		out = d.finish(out, el)
	}
	return out
}

func (d *decoder) finish(out []event.Event, el *list.Element) []event.Event {
	c := el.Value.(*call)
	d.order.Remove(el)
	delete(d.pending, c.id)
	if e, ok := c.event(); ok {
		out = append(out, e)
	}
	return out
}

func (c *call) add(r record) {
	switch r.kind {
	case "SYSCALL":
		c.syscall, c.names = fields(r.body), fields(r.enriched)
	case "EXECVE":
		if c.args == nil {
			c.args = &arguments{}
		}
		c.args.add(r.body)
	case "CWD":
		c.cwd = clip(text(fields(r.body)["cwd"]), maxPath)
	case "PATH":
		if len(c.paths) < maxPaths {
			f := fields(r.body)
			c.paths = append(c.paths, pathRecord{clip(text(f["name"]), maxPath), f["nametype"]})
		}
	case "SOCKADDR":
		c.sockaddr = clip(fields(r.body)["saddr"], 256)
	case "OBJ_PID":
		c.target, _ = number(fields(r.body)["opid"])
	case "OPENAT2":
		c.how = fields(r.body)["oflag"]
	case "PROCTITLE":
		c.title = fields(r.body)["proctitle"]
	}
}

func (c *call) name() string {
	return syscallName(c.syscall["arch"], c.syscall["syscall"], c.names["SYSCALL"])
}

// arg returns argument i of the system call. They are written in hex.
func (c *call) arg(i int) uint64 {
	v, _ := strconv.ParseUint(c.syscall["a"+strconv.Itoa(i)], 16, 64)
	return v
}

const (
	openAccessMode = 0o3
	openCreate     = 0o100
	atFDCWD        = -100
	atRemoveDir    = 0x200
	inProgress     = "-115" // EINPROGRESS, the normal result of a non-blocking connect
)

// event builds the event once all records are in. ok is false for calls that are
// of no interest.
func (c *call) event() (event.Event, bool) {
	e := event.Event{
		Time: c.time, Sensor: Sensor,
		Host: event.Host{Name: c.node, OS: "linux"},
		Proc: c.process(),
	}
	if e.Proc == nil {
		return e, false
	}
	name := c.name()
	ok := c.syscall["success"] == "yes"
	switch name {
	case "execve", "execveat":
		if !ok {
			return e, false
		}
		e.Kind = event.KindExec
		if c.args != nil {
			e.Proc.Argv, e.Proc.ArgvTruncated = c.args.list()
		} else {
			e.Proc.Argv, e.Proc.ArgvTruncated = fromProctitle(c.title)
		}
	case "exit_group":
		// The call does not return, so it has no result. A process that a signal
		// ended never gets here.
		e.Kind, e.Exit = event.KindExit, &event.Exit{Code: int(c.arg(0) & 0xff)}
	case "connect":
		// A refused or slow connection is still an attempt to reach a target.
		n, valid := parseSockaddr(c.sockaddr)
		if !valid {
			return e, false
		}
		e.Kind, e.Net = event.KindConnect, n
	case "open", "openat", "openat2", "creat":
		file := c.path("NORMAL", "CREATE")
		if !ok || file == "" {
			return e, false
		}
		e.Kind, e.File = event.KindOpen, &event.File{Path: file}
		flags := c.openFlags(name)
		e.File.Write = flags&openAccessMode != 0
		e.File.Create = flags&openCreate != 0
	case "unlink", "unlinkat":
		file := c.path("DELETE")
		if !ok || file == "" || name == "unlinkat" && c.arg(2)&atRemoveDir != 0 {
			return e, false
		}
		e.Kind, e.File = event.KindUnlink, &event.File{Path: file}
	case "chmod", "fchmod", "fchmodat", "fchmodat2":
		// fchmod logs the inode but no name.
		file := c.path("NORMAL")
		if !ok || file == "" {
			return e, false
		}
		mode := c.arg(1)
		if strings.HasPrefix(name, "fchmodat") {
			mode = c.arg(2)
		}
		e.Kind, e.File = event.KindChmod, &event.File{Path: file, Mode: uint32(mode) & 0o7777}
	case "kill", "tkill", "tgkill":
		sig := c.arg(1)
		if name == "tgkill" {
			sig = c.arg(2)
		}
		if !ok || sig == 0 || sig > 64 {
			return e, false
		}
		// The argument can be a PID in the namespace of a container. OBJ_PID is
		// the host PID. Without it the target is unknown (0).
		e.Kind, e.Signal = event.KindSignal, &event.Signal{Number: int(sig), TargetPID: c.target}
	case "landlock_restrict_self":
		if !ok {
			return e, false
		}
		e.Kind, e.Sandbox = event.KindSandbox, &event.Sandbox{Mechanism: "landlock"}
	default:
		return e, false
	}
	return e, true
}

func (c *call) process() *event.Process {
	f := c.syscall
	pid, ok := number(f["pid"])
	if !ok || pid == 0 {
		return nil
	}
	p := &event.Process{
		PID: pid, UID: id(f["uid"]), EUID: id(f["euid"]),
		Comm: clip(text(f["comm"]), maxField), Exe: clip(text(f["exe"]), maxPath),
		Cwd:  c.cwd,
		User: clip(userName(c.names["UID"]), maxField),
	}
	p.PPID, _ = number(f["ppid"])
	if tty := f["tty"]; tty != "" && tty != "?" {
		p.TTY = event.Ptr(tty != "(none)")
	}
	return p
}

func id(v string) *uint32 {
	n, ok := number(v)
	if !ok || n == unsetID {
		return nil
	}
	return &n
}

// userName drops the placeholders auditd writes when it cannot name a user.
func userName(v string) string {
	v = strings.Trim(v, `"`)
	if v == "unset" || strings.HasPrefix(v, "unknown(") {
		return ""
	}
	return v
}

// path returns the last named path of one of the given types as an absolute
// path, or "" when it cannot be made absolute.
func (c *call) path(types ...string) string {
	name := ""
	for _, p := range c.paths {
		for _, t := range types {
			if p.nametype == t && p.name != "" {
				name = p.name
			}
		}
	}
	if name == "" || strings.HasPrefix(name, "/") {
		return name
	}
	// A relative name starts at the working directory, unless the call named an
	// open directory, which the log identifies only by number.
	switch c.name() {
	case "openat", "openat2", "unlinkat", "fchmodat", "fchmodat2":
		if int32(uint32(c.arg(0))) != atFDCWD {
			return ""
		}
	}
	if !strings.HasPrefix(c.cwd, "/") {
		return ""
	}
	return clip(path.Join(c.cwd, name), maxPath)
}

func (c *call) openFlags(name string) uint64 {
	switch name {
	case "open":
		return c.arg(1)
	case "openat":
		return c.arg(2)
	case "openat2":
		// OPENAT2 writes the flags in octal.
		v, _ := strconv.ParseUint(c.how, 8, 64)
		return v
	}
	return 1 | openCreate // creat
}

// parseSockaddr decodes the raw struct sockaddr of an IPv4 or IPv6 address. The
// family is in host order. All supported architectures are little-endian. Port
// and address are in network order.
func parseSockaddr(s string) (*event.Net, bool) {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) < 8 {
		return nil, false
	}
	n := &event.Net{DstPort: binary.BigEndian.Uint16(b[2:4])}
	switch family := binary.LittleEndian.Uint16(b[:2]); {
	case family == 2:
		n.DstIP = netip.AddrFrom4([4]byte(b[4:8])).String()
	case family == 10 && len(b) >= 24:
		n.DstIP = netip.AddrFrom16([16]byte(b[8:24])).Unmap().String()
	default:
		return nil, false // Unix, netlink and others
	}
	return n, true
}
