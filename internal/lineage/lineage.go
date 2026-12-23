// Package lineage keeps the process tree of each host.
//
// The parent of a process is recorded when the process first appears and is
// never changed afterwards. The kernel re-parents orphans to init, and attack
// tools use setsid and double forks; neither removes a process from the tree it
// was born in.
package lineage

import (
	"strconv"
	"time"

	"github.com/theHabesa1/syscadence/internal/event"
)

const (
	// maxDepth bounds ancestor walks and the length of parent chains.
	maxDepth = 64
	// startSlack is how far two start times may differ and still mean the same
	// process. Sensors round differently.
	startSlack = 1500 * time.Millisecond
	// linger keeps an exited process findable for late events.
	linger = 30 * time.Second
)

// Node is one process. T is the caller's per-process data.
type Node[T any] struct {
	Proc   event.Process
	Parent *Node[T] // nil when unknown
	Born   time.Time
	Execs  int // successful execs seen in this PID
	Exited bool
	Ended  time.Time
	Data   T

	depth int
}

// Name is the current program name.
func (n *Node[T]) Name() string { return n.Proc.Name() }

// Ancestors calls fn for the parent, grandparent and so on until fn returns
// false or the chain ends.
func (n *Node[T]) Ancestors(fn func(*Node[T]) bool) {
	for p, i := n.Parent, 0; p != nil && i < 2*maxDepth; p, i = p.Parent, i+1 {
		if !fn(p) {
			return
		}
	}
}

// Tree is the set of processes seen on one host. It is not safe for concurrent
// use.
type Tree[T any] struct {
	byPID    map[uint32]*Node[T]
	byUnique map[string]*Node[T]
	max      int
}

// New returns a tree that holds at most max live processes.
func New[T any](max int) *Tree[T] {
	return &Tree[T]{byPID: map[uint32]*Node[T]{}, byUnique: map[string]*Node[T]{}, max: max}
}

// Len is the number of processes that can still be looked up.
func (t *Tree[T]) Len() int { return len(t.byPID) }

// Find returns the node for a process description, or nil.
func (t *Tree[T]) Find(p *event.Process) *Node[T] {
	if p == nil {
		return nil
	}
	if p.UniqueID != "" {
		if n := t.byUnique[p.UniqueID]; n != nil {
			return n
		}
	}
	n := t.byPID[p.PID]
	if n == nil || !same(&n.Proc, p) {
		return nil
	}
	return n
}

// same reports whether two descriptions with one PID mean one process.
func same(a, b *event.Process) bool {
	if a.UniqueID != "" && b.UniqueID != "" {
		return a.UniqueID == b.UniqueID
	}
	if a.Start.IsZero() || b.Start.IsZero() {
		return true
	}
	d := a.Start.Sub(b.Start)
	return d < startSlack && d > -startSlack
}

// Ensure returns the node for p and creates it when it is new. created tells
// the caller to initialise Data. isStart is true for fork and exec events: an
// exited PID that starts again is a new process.
func (t *Tree[T]) Ensure(p *event.Process, at time.Time, isStart bool) (n *Node[T], created bool) {
	if n = t.Find(p); n != nil && !(isStart && n.Exited) {
		return n, false
	}
	n = &Node[T]{Proc: *p, Born: at}
	n.Proc.Parent = nil
	n.Parent = t.parentOf(p, at, 0)
	if n.Parent == n {
		n.Parent = nil
	}
	if n.Parent != nil {
		n.depth = n.Parent.depth + 1
		if n.depth > maxDepth {
			// A process that keeps forking and exiting would grow the chain
			// for ever. Skip half of it; per-process data is inherited by the
			// caller, so the session is not lost.
			anc := n.Parent
			for i := 0; i < maxDepth/2 && anc.Parent != nil; i++ {
				anc = anc.Parent
			}
			n.Parent, n.depth = anc, anc.depth+1
		}
	}
	if len(t.byPID) >= t.max {
		t.Prune(at)
		if len(t.byPID) >= t.max {
			t.dropAny()
		}
	}
	t.byPID[p.PID] = n
	if p.UniqueID != "" {
		t.byUnique[p.UniqueID] = n
	}
	return n, true
}

func (t *Tree[T]) parentOf(p *event.Process, at time.Time, depth int) *Node[T] {
	if p.ParentUniqueID != "" {
		if n := t.byUnique[p.ParentUniqueID]; n != nil {
			return n
		}
	}
	if p.Parent != nil {
		if n := t.Find(p.Parent); n != nil {
			return n
		}
		// The sensor described a parent whose own start was never seen.
		inline := *p.Parent
		inline.Parent = nil
		if inline.PID != 0 && inline.PID != p.PID {
			n := &Node[T]{Proc: inline, Born: at}
			if depth < 8 && p.Parent.Parent != nil {
				if gp := t.parentOf(p.Parent, at, depth+1); gp != nil && gp.Proc.PID != p.PID {
					n.Parent, n.depth = gp, gp.depth+1
				}
			} else if gp := t.byPID[inline.PPID]; gp != nil && inline.PPID != 0 && gp.Proc.PID != p.PID {
				n.Parent, n.depth = gp, gp.depth+1
			}
			t.byPID[inline.PID] = n
			if inline.UniqueID != "" {
				t.byUnique[inline.UniqueID] = n
			}
			return n
		}
	}
	if p.PPID == 0 || p.PPID == p.PID {
		return nil
	}
	return t.byPID[p.PPID]
}

// Exit marks a process as ended.
func (t *Tree[T]) Exit(n *Node[T], at time.Time) { n.Exited, n.Ended = true, at }

// Prune forgets processes that ended a while ago. Children keep their ancestors
// alive through Parent pointers, so lineage is not lost.
func (t *Tree[T]) Prune(now time.Time) {
	for pid, n := range t.byPID {
		if n.Exited && now.Sub(n.Ended) > linger {
			t.remove(pid, n)
		}
	}
}

// dropAny makes room when every tracked process is still alive. It removes about
// one percent, chosen by map order: picking the oldest would need a sort.
func (t *Tree[T]) dropAny() {
	n := t.max/100 + 1
	for pid, node := range t.byPID {
		if n == 0 {
			return
		}
		t.remove(pid, node)
		n--
	}
}

func (t *Tree[T]) remove(pid uint32, n *Node[T]) {
	delete(t.byPID, pid)
	if u := n.Proc.UniqueID; u != "" && t.byUnique[u] == n {
		delete(t.byUnique, u)
	}
}

// Key identifies a process for display and hashing.
func Key(host string, p *event.Process) string {
	if p.UniqueID != "" {
		return host + "/" + p.UniqueID
	}
	k := host + "/" + strconv.FormatUint(uint64(p.PID), 10)
	if !p.Start.IsZero() {
		k += "/" + strconv.FormatInt(p.Start.UnixMilli(), 10)
	}
	return k
}
