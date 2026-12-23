package tetragon

import (
	"container/list"
	"encoding/base64"
	"strconv"
	"strings"
	"time"

	"github.com/theHabesa1/syscadence/internal/event"
)

const (
	maxImages = 32768
	maxForks  = 4096
	maxChain  = 32
	maxExecID = 1024
)

// image is one program that ran in a process. Tetragon gives every execve a new
// exec_id, and when a process replaces its program, "parent" is the previous
// program of the same PID. The engine needs one identity per process, because
// "the same PID ran sh twice" is evidence. So every image keeps the exec_id of
// the first program seen in its PID, and the real parent.
type image struct {
	execID string // key in the cache
	id     string // identity reported in events
	pid    uint32
	ppid   uint32
	parent string // identity of the real parent
	start  time.Time

	parentExecID string // cache key of the real parent, if it was seen

	docker   string
	runtime  bool // a container runtime such as runc
	injected *bool
	// sid is known only when a setsid call was seen in this process or in an
	// ancestor. A session id changes in no other way.
	sid uint32
}

// images is a bounded cache of images, least recently used first out. When an
// entry is lost, an event still gets an identity from its own fields.
type images struct {
	byID  map[string]*list.Element
	order *list.List
	max   int
}

func newImages(limit int) *images {
	return &images{byID: map[string]*list.Element{}, order: list.New(), max: limit}
}

func (c *images) get(execID string) *image {
	el := c.byID[execID]
	if el == nil {
		return nil
	}
	c.order.MoveToFront(el)
	return el.Value.(*image)
}

func (c *images) put(m *image) {
	if el := c.byID[m.execID]; el != nil {
		el.Value = m
		c.order.MoveToFront(el)
		return
	}
	if len(c.byID) >= c.max {
		last := c.order.Back()
		delete(c.byID, last.Value.(*image).execID)
		c.order.Remove(last)
	}
	c.byID[m.execID] = c.order.PushFront(m)
}

// identify returns the image of p. chain holds the parent and the ancestors the
// event carries, nearest first; both can be missing.
func (d *decoder) identify(p *process, chain []*process) *image {
	if p.ExecID == "" || len(p.ExecID) > maxExecID {
		return nil
	}
	if m := d.images.get(p.ExecID); m != nil {
		return m
	}
	m := &image{
		execID: p.ExecID, id: p.ExecID, pid: p.PID.value(), start: p.StartTime,
		docker: p.Docker, runtime: isRuntime(p),
	}
	var parent *image // the real parent, nil when nothing is known about it
	next := p.ParentExecID
	if next == "" && len(chain) > 0 {
		next = chain[0].ExecID
	}
	for i := 0; i < maxChain && next != ""; i++ {
		desc := find(chain, next)
		pid, ok := pidOf(next)
		if !ok && desc != nil {
			pid, ok = desc.PID.value(), true
		}
		if !ok {
			break
		}
		if pid != m.pid {
			parent = d.images.get(next)
			if parent == nil && desc != nil {
				parent = d.identify(desc, after(chain, desc))
			}
			m.ppid, m.parent = pid, next
			break
		}
		// "next" is an earlier program of the same process.
		if known := d.images.get(next); known != nil {
			m.id, m.start, m.sid = known.id, known.start, known.sid
			m.parent, m.ppid = known.parent, known.ppid
			if known.docker == m.docker {
				m.injected = known.injected
			}
			parent = d.images.get(known.parentExecID)
			m.parentExecID = known.parentExecID
			break
		}
		m.id, next = next, ""
		if desc != nil {
			next = desc.ParentExecID
			if !desc.StartTime.IsZero() {
				m.start = desc.StartTime
			}
		}
	}
	if parent != nil {
		m.parent, m.parentExecID = parent.id, parent.execID
		if m.sid == 0 {
			m.sid = parent.sid
		}
	}
	d.adoptFork(p, m)
	if m.injected == nil {
		m.injected = injected(p, m, parent)
	}
	d.images.put(m)
	return m
}

// injected reports whether the process was put into its container from outside.
// in_init_tree is false for such a process, but also for its children, so the
// place of the parent decides. nil means unknown.
func injected(p *process, m, parent *image) *bool {
	switch {
	case m.docker == "" || p.InInitTree == nil:
		return nil
	case *p.InInitTree:
		return event.Ptr(false)
	case parent == nil:
		return nil
	}
	return event.Ptr(parent.docker != m.docker || parent.runtime)
}

// adoptFork joins the two identities of a process that acted between fork and
// its first execve. Rust and Python set up a sandbox in exactly that gap.
func (d *decoder) adoptFork(p *process, m *image) {
	if !p.hasFlag("clone") {
		return
	}
	if !p.hasFlag("execve") && !p.hasFlag("procFS") {
		if len(d.forks) >= maxForks {
			clear(d.forks)
		}
		d.forks[m.pid] = m.execID
		return
	}
	forkID, ok := d.forks[m.pid]
	if !ok {
		return
	}
	delete(d.forks, m.pid)
	if f := d.images.get(forkID); f != nil && f.parent == m.parent {
		m.id, m.start, m.sid = f.id, f.start, f.sid
	}
}

// isRuntime recognises the container runtimes that place a process into a
// container from outside.
func isRuntime(p *process) bool {
	switch name := p.Binary[strings.LastIndexByte(p.Binary, '/')+1:]; name {
	case "runc", "crun", "youki", "conmon", "containerd-shim", "containerd-shim-runc-v2":
		return true
	case "exe": // runc starts itself again through /proc/self/exe
		return strings.HasPrefix(p.Arguments, "init")
	}
	return false
}

func find(chain []*process, execID string) *process {
	for _, p := range chain {
		if p.ExecID == execID && execID != "" {
			return p
		}
	}
	return nil
}

func after(chain []*process, p *process) []*process {
	for i := range chain {
		if chain[i] == p {
			return chain[i+1:]
		}
	}
	return nil
}

// pidOf reads the PID out of an exec_id. Tetragon v1.8.0 builds it as
// base64("<node name>:<start in ktime ns>:<pid>") in pkg/process/process_id_linux.go.
func pidOf(execID string) (uint32, bool) {
	if len(execID) > maxExecID {
		return 0, false
	}
	raw, err := base64.StdEncoding.DecodeString(execID)
	if err != nil {
		return 0, false
	}
	text := string(raw)
	pid, err := strconv.ParseUint(text[strings.LastIndexByte(text, ':')+1:], 10, 32)
	return uint32(pid), err == nil && strings.Count(text, ":") >= 2
}
