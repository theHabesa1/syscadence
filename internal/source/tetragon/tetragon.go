// Package tetragon decodes the JSON export of Cilium Tetragon, one event per
// line, as written to /var/log/tetragon/tetragon.log or printed by the
// export-stdout container.
//
// Field names and their meaning follow api/v1/tetragon/tetragon.proto of
// Tetragon v1.8.0. The exporter uses protobuf JSON with proto names: plain
// fields that are zero are left out, wrapped values (pid, uid) and the members
// of "arg" are written even when they are zero, and 64-bit numbers are strings.
//
// Which kernel hooks produce events depends on the TracingPolicies. The decoder
// understands the ones in deploy/tetragon and a few common upstream ones, and
// ignores everything else. Tetragon does not say what the standard streams of a
// process are, nor whether it has a terminal, so Stdio and TTY stay unknown.
package tetragon

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/theHabesa1/syscadence/internal/catalog"
	"github.com/theHabesa1/syscadence/internal/event"
	"github.com/theHabesa1/syscadence/internal/source"
)

// Sensor is the value of event.Event.Sensor for decoded records.
const Sensor = "tetragon"

const (
	maxPath      = 4096
	maxField     = 1024
	maxAncestors = 16
	// invalidUID is what Tetragon and the kernel use for "no user known".
	invalidUID = 1<<32 - 1
)

// New returns a decoder for Tetragon's JSON export.
func New() source.Decoder {
	return &decoder{cat: catalog.Default(), images: newImages(maxImages), forks: map[uint32]string{}}
}

type decoder struct {
	cat    *catalog.Catalog
	images *images
	// forks maps a PID to the identity it had before its first execve.
	forks map[uint32]string
}

// Flush implements source.Decoder. The decoder holds nothing back.
func (*decoder) Flush() []event.Event { return nil }

// number accepts both JSON forms of a protobuf integer: 32-bit values are
// numbers, 64-bit values are strings.
type number int64

// UnmarshalJSON implements json.Unmarshaler.
func (n *number) UnmarshalJSON(b []byte) error {
	text := strings.Trim(string(b), `"`)
	if text == "null" {
		return nil
	}
	if v, err := strconv.ParseInt(text, 10, 64); err == nil {
		*n = number(v)
		return nil
	}
	v, err := strconv.ParseUint(text, 10, 64)
	if err != nil {
		return errors.New("not an integer")
	}
	*n = number(v)
	return nil
}

func (n *number) value() uint32 {
	if n == nil || *n < 0 || *n > invalidUID {
		return 0
	}
	return uint32(*n)
}

type process struct {
	ExecID       string    `json:"exec_id"`
	ParentExecID string    `json:"parent_exec_id"`
	PID          *number   `json:"pid"`
	UID          *number   `json:"uid"`
	Cwd          string    `json:"cwd"`
	Binary       string    `json:"binary"`
	Arguments    string    `json:"arguments"`
	Flags        string    `json:"flags"`
	StartTime    time.Time `json:"start_time"`
	Docker       string    `json:"docker"`
	InInitTree   *bool     `json:"in_init_tree"`
	User         struct {
		Name string `json:"name"`
	} `json:"user"`
	Pod *struct {
		Namespace string `json:"namespace"`
		Name      string `json:"name"`
		Container struct {
			ID    string `json:"id"`
			Name  string `json:"name"`
			Image struct {
				Name string `json:"name"`
			} `json:"image"`
		} `json:"container"`
	} `json:"pod"`
	Credentials *struct {
		EUID *number `json:"euid"`
	} `json:"process_credentials"`
	BinaryProperties *struct {
		Setuid *number `json:"setuid"`
	} `json:"binary_properties"`
	Environment []struct {
		Key   string `json:"Key"`
		Value string `json:"Value"`
	} `json:"environment_variables"`
}

func (p *process) hasFlag(name string) bool {
	for f := range strings.FieldsSeq(p.Flags) {
		if f == name {
			return true
		}
	}
	return false
}

// body has the parts that all event types share, plus those of single types.
type body struct {
	Process   *process   `json:"process"`
	Parent    *process   `json:"parent"`
	Ancestors []*process `json:"ancestors"`

	// process_exit
	Signal string    `json:"signal"`
	Status number    `json:"status"` // absent means zero
	Time   time.Time `json:"time"`

	// process_kprobe, process_lsm and process_tracepoint
	FunctionName string     `json:"function_name"`
	Subsys       string     `json:"subsys"`
	Event        string     `json:"event"`
	Args         []argument `json:"args"`
	Return       *argument  `json:"return"`
}

type record struct {
	Exec       *body     `json:"process_exec"`
	Exit       *body     `json:"process_exit"`
	Kprobe     *body     `json:"process_kprobe"`
	LSM        *body     `json:"process_lsm"`
	Tracepoint *body     `json:"process_tracepoint"`
	NodeName   string    `json:"node_name"`
	Time       time.Time `json:"time"`
}

// Decode implements source.Decoder.
func (d *decoder) Decode(line []byte) ([]event.Event, error) {
	var r record
	if err := json.Unmarshal(line, &r); err != nil {
		return nil, fmt.Errorf("tetragon: %w", jsonError(err))
	}
	var b *body
	switch {
	case r.Exec != nil:
		b = r.Exec
	case r.Exit != nil:
		b = r.Exit
	case r.Kprobe != nil:
		b = r.Kprobe
	case r.LSM != nil:
		b = r.LSM
	case r.Tracepoint != nil:
		b = r.Tracepoint
	case r.Time.IsZero() && r.NodeName == "":
		return nil, errors.New("tetragon: not a Tetragon event: no event object, time or node_name")
	default:
		return nil, nil // an event type we do not use, such as process_loader
	}
	if b.Process == nil || b.Process.PID == nil {
		return nil, errors.New("tetragon: event has no process.pid")
	}
	if r.Time.IsZero() {
		r.Time = b.Time
	}
	if r.Time.IsZero() {
		return nil, errors.New("tetragon: event has no time")
	}
	chain := b.chain()
	m := d.identify(b.Process, chain)
	e := event.Event{
		Time: r.Time, Sensor: Sensor,
		Host: event.Host{Name: clip(r.NodeName, maxField), OS: osOf(b.Process.Binary)},
		Proc: d.process(b.Process, chain, m),
	}
	switch {
	case r.Exec != nil:
		e.Kind = event.KindExec
	case r.Exit != nil:
		e.Kind = event.KindExit
		e.Exit = &event.Exit{Code: int(b.Status), Signal: signalNumber(b.Signal)}
		delete(d.forks, e.Proc.PID)
	case r.Tracepoint != nil:
		if !tracepoint(&e, b) {
			return nil, nil
		}
	default:
		if !hook(&e, b, m) {
			return nil, nil
		}
	}
	return []event.Event{e}, nil
}

// jsonError drops the input from an error message: an argument list can hold a
// password.
func jsonError(err error) error {
	var te *json.UnmarshalTypeError
	if errors.As(err, &te) {
		return fmt.Errorf("field %s has the wrong type", te.Field)
	}
	var se *json.SyntaxError
	if errors.As(err, &se) {
		return fmt.Errorf("invalid JSON at byte %d", se.Offset)
	}
	return errors.New("invalid value in the record")
}

// chain lists the parent and its ancestors, nearest first.
func (b *body) chain() []*process {
	var out []*process
	if b.Parent != nil {
		out = append(out, b.Parent)
	}
	for _, a := range b.Ancestors {
		if a != nil && len(out) < maxAncestors {
			out = append(out, a)
		}
	}
	return out
}

// process converts a process and hangs its known ancestors below Parent.
func (d *decoder) process(p *process, chain []*process, m *image) *event.Process {
	out := d.convert(p, m)
	child := out
	for i, a := range chain {
		// PID 0 is the kernel. The same PID is an earlier program of the same
		// process, not a parent.
		if pid := a.PID.value(); pid == 0 || pid == child.PID {
			continue
		}
		next := d.convert(a, d.identify(a, chain[i+1:]))
		if child.PPID != 0 && child.PPID != next.PID {
			break // a gap in the list: the next entry is not the parent
		}
		child.Parent, child.PPID = next, next.PID
		child = next
	}
	return out
}

func (d *decoder) convert(p *process, m *image) *event.Process {
	out := &event.Process{
		PID: p.PID.value(), Start: p.StartTime,
		Exe: clip(p.Binary, maxPath), Cwd: clip(p.Cwd, maxPath),
		UID: uid(p.UID), User: clip(p.User.Name, maxField),
		Container: container(p, m), EnvTags: d.envTags(p),
	}
	if m != nil {
		out.UniqueID, out.ParentUniqueID = m.id, m.parent
		out.PPID, out.Start, out.SID = m.ppid, m.start, m.sid
	}
	if p.Binary != "" {
		// Tetragon does not export argv[0]. The path stands in for it.
		out.Argv, out.ArgvTruncated = splitArguments(d.cat, out.Exe, p.Arguments)
	}
	if p.hasFlag("truncArgs") || p.hasFlag("errorArgs") {
		out.ArgvTruncated = true
	}
	switch {
	case p.Credentials != nil && p.Credentials.EUID != nil:
		out.EUID = uid(p.Credentials.EUID)
	case p.BinaryProperties != nil && p.BinaryProperties.Setuid != nil:
		out.EUID = uid(p.BinaryProperties.Setuid) // the program file is setuid
	}
	return out
}

func container(p *process, m *image) *event.Container {
	if p.Docker == "" && p.Pod == nil {
		return nil
	}
	// "docker" is the container id cut to 31 characters. It is on every event of
	// a container, while pod details can arrive later, so it is the stable key.
	c := &event.Container{ID: clip(p.Docker, maxField)}
	if p.Pod != nil {
		if c.ID == "" {
			id := p.Pod.Container.ID
			c.ID = clip(id[strings.LastIndexByte(id, '/')+1:], maxField)
		}
		c.Name = clip(p.Pod.Container.Name, maxField)
		c.Image = clip(p.Pod.Container.Image.Name, maxField)
		c.Pod = clip(p.Pod.Name, maxField)
		if p.Pod.Namespace != "" && c.Pod != "" {
			c.Pod = clip(p.Pod.Namespace, maxField) + "/" + c.Pod
		}
	}
	if m != nil {
		c.Injected = m.injected
	}
	return c
}

// envTags keeps the allow-listed marker variables. Everything else is dropped
// here, even when Tetragon was configured to export more.
func (d *decoder) envTags(p *process) map[string]string {
	var out map[string]string
	for _, v := range p.Environment {
		if d.cat.IsEnvTag(v.Key) {
			if out == nil {
				out = map[string]string{}
			}
			out[v.Key] = clip(v.Value, 128)
		}
	}
	return out
}

func uid(n *number) *uint32 {
	if n == nil || *n < 0 || *n >= invalidUID {
		return nil
	}
	return event.Ptr(uint32(*n))
}

func osOf(binary string) string {
	if len(binary) > 2 && binary[1] == ':' && binary[2] == '\\' {
		return "windows"
	}
	return "linux"
}

// clip bounds a string that comes from the sensor.
func clip(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	return strings.ToValidUTF8(s[:limit], "")
}
