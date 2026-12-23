package lineage

import (
	"testing"
	"time"

	"github.com/theHabesa1/syscadence/internal/event"
)

var t0 = time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

func proc(pid, ppid uint32, exe string, start time.Time) *event.Process {
	return &event.Process{PID: pid, PPID: ppid, Exe: exe, Start: start}
}

func TestReparentingKeepsTheOriginalParent(t *testing.T) {
	tr := New[int](100)
	agent, _ := tr.Ensure(proc(10, 1, "/usr/bin/agent", t0), t0, true)
	mid, _ := tr.Ensure(proc(11, 10, "/bin/sh", t0), t0, true)
	leaf, _ := tr.Ensure(proc(12, 11, "/bin/sh", t0), t0, true)
	tr.Exit(mid, t0.Add(time.Second))
	tr.Prune(t0.Add(time.Hour))

	// After setsid and a double fork the kernel reports init as the parent.
	again, created := tr.Ensure(proc(12, 1, "/usr/bin/nmap", t0), t0.Add(time.Hour), true)
	if created || again != leaf {
		t.Fatal("exec in a known PID made a new process")
	}
	var names []string
	leaf.Ancestors(func(n *Node[int]) bool { names = append(names, n.Name()); return true })
	if len(names) != 2 || leaf.Parent.Parent != agent {
		t.Fatalf("ancestors = %v", names)
	}
}

func TestPIDReuse(t *testing.T) {
	tr := New[int](100)
	a, _ := tr.Ensure(proc(50, 1, "a", t0), t0, true)
	b, created := tr.Ensure(proc(50, 1, "b", t0.Add(time.Minute)), t0.Add(time.Minute), true)
	if !created || a == b {
		t.Fatal("different start time must be a different process")
	}
	// Without start times, an exit followed by a start means reuse.
	c, _ := tr.Ensure(&event.Process{PID: 60}, t0, true)
	tr.Exit(c, t0)
	if d, created := tr.Ensure(&event.Process{PID: 60}, t0, true); !created || c == d {
		t.Fatal("a start after an exit must be a different process")
	}
}

func TestInlineParent(t *testing.T) {
	tr := New[int](100)
	p := proc(70, 69, "/bin/sh", t0)
	p.Parent = &event.Process{PID: 69, PPID: 1, Exe: "/usr/sbin/nginx"}
	n, _ := tr.Ensure(p, t0, true)
	if n.Parent == nil || n.Parent.Name() != "nginx" {
		t.Fatalf("inline parent not used: %+v", n.Parent)
	}
}

func TestBounds(t *testing.T) {
	tr := New[int](50)
	for i := uint32(2); i < 5000; i++ { // an endless fork-and-exit chain
		n, _ := tr.Ensure(proc(i, i-1, "x", t0), t0, true)
		if n.depth > maxDepth {
			t.Fatalf("depth %d", n.depth)
		}
		steps := 0
		n.Ancestors(func(*Node[int]) bool { steps++; return true })
		if steps > maxDepth {
			t.Fatalf("%d ancestors", steps)
		}
	}
	if tr.Len() > 50 {
		t.Fatalf("%d processes kept", tr.Len())
	}
	// A process that names itself as its parent must not loop.
	n, _ := tr.Ensure(proc(9999, 9999, "self", t0), t0, true)
	n.Ancestors(func(*Node[int]) bool { return true })
}

func TestInlineAncestors(t *testing.T) {
	tr := New[int](100)
	p := proc(80, 79, "/usr/bin/id", t0)
	p.Parent = proc(79, 78, "/bin/sh", t0)
	p.Parent.Parent = proc(78, 1, "/usr/sbin/nginx", t0)
	n, _ := tr.Ensure(p, t0, true)
	if n.Parent == nil || n.Parent.Parent == nil || n.Parent.Parent.Name() != "nginx" {
		t.Fatal("the grandparent the sensor described is lost")
	}
}
