package cloud

import (
	"time"

	"github.com/theHabesa1/syscadence/internal/verdict"
)

// State is what must survive between two runs of an engine that rebuilds its
// events from storage: the ids of the sessions and what was already reported.
// It holds no events. Its JSON form is internal to one deployment.
type State struct {
	Key   string `json:"key"`
	Whole View   `json:"whole"`
	// Addresses holds the sessions per account and source address.
	Addresses map[string]View        `json:"addresses,omitempty"`
	Marks     map[verdict.Class]Mark `json:"marks"`
}

// View is the lasting part of one session.
type View struct {
	ID     string    `json:"id"`
	First  time.Time `json:"first"`
	Last   time.Time `json:"last"`
	Opener string    `json:"opener,omitempty"`
}

// Mark is what was reported for one class.
type Mark struct {
	Severity  verdict.Severity `json:"severity"`
	Score     int              `json:"score"`
	Whole     bool             `json:"whole,omitempty"`
	Covered   []string         `json:"covered,omitempty"`
	Revisions map[string]int   `json:"revisions"`
}

// Snapshot returns the state of one credential, named by Key. It returns false
// when nothing was reported about the credential, so nothing needs to be kept.
func (e *Engine) Snapshot(key string) (State, bool) {
	id := e.identities[key]
	if id == nil || len(id.marks) == 0 {
		return State{}, false
	}
	st := State{Key: key, Whole: id.all.view(), Addresses: map[string]View{}, Marks: map[verdict.Class]Mark{}}
	for k, s := range id.byAddr {
		st.Addresses[k] = s.view()
	}
	for class, m := range id.marks {
		out := Mark{Severity: m.severity, Score: m.score, Whole: m.whole, Covered: sortedKeys(m.covered), Revisions: map[string]int{}}
		for k, n := range m.revisions {
			out.Revisions[k] = n
		}
		st.Marks[class] = out
	}
	return st, true
}

// Restore loads a state before the events of its window are replayed.
func (e *Engine) Restore(st State) {
	if old := e.identities[st.Key]; old != nil {
		e.forget(old)
	}
	id := &identity{
		key: st.Key, all: st.Whole.session(), byAddr: map[string]*session{},
		ids: map[string]bool{}, marks: map[verdict.Class]*mark{},
	}
	id.elem = e.order.PushFront(id)
	e.identities[st.Key] = id
	e.sessions++
	for k, v := range st.Addresses {
		id.byAddr[k] = v.session()
		e.sessions++
	}
	for class, m := range st.Marks {
		in := &mark{severity: m.Severity, score: m.Score, whole: m.Whole, covered: map[string]bool{}, revisions: map[string]int{}}
		for _, s := range m.Covered {
			in.covered[s] = true
		}
		for k, n := range m.Revisions {
			in.revisions[k] = n
		}
		id.marks[class] = in
	}
}

func (s *session) view() View { return View{ID: s.id, First: s.first, Last: s.last, Opener: s.opener} }

// session returns an empty session. It counts as trimmed, because its start may
// lie before the events that are replayed next.
func (v View) session() *session {
	return &session{id: v.ID, first: v.First, last: v.Last, opener: v.Opener, trimmed: true, sensors: map[string]bool{}}
}
