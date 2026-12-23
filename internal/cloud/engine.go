package cloud

import (
	"cmp"
	"container/list"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/theHabesa1/syscadence/internal/event"
	"github.com/theHabesa1/syscadence/internal/score"
	"github.com/theHabesa1/syscadence/internal/verdict"
)

// growth is how many points a finding must gain to be reported again.
const growth = 10

// Engine correlates cloud calls. It is not safe for concurrent use.
type Engine struct {
	cfg        Config
	allow      []allowRule
	identities map[string]*identity
	order      *list.List // most recently seen first
	agents     map[string]string
	sessions   int // over both views
	calls      int // references held over both views
}

// New returns an engine. Settings that cannot work are replaced by the defaults
// or ignored; Config.Validate reports them.
func New(cfg Config) *Engine {
	cfg = cfg.withDefaults()
	return &Engine{
		cfg: cfg, allow: compileAllow(cfg.AllowPrincipals),
		identities: map[string]*identity{}, order: list.New(), agents: map[string]string{},
	}
}

// Process takes one event and returns what is new to report. Events may arrive
// late, out of order and more than once.
func (e *Engine) Process(ev event.Event) []verdict.Verdict {
	id, s, c := e.record(&ev)
	if id == nil || !id.due(c) {
		return nil
	}
	id.unread, id.readAt = 0, id.all.last
	return e.judge(id, s)
}

// Wants reports whether Process would look at the event. A store can leave out
// the others.
func (e *Engine) Wants(ev event.Event) bool {
	if _, ok := Key(ev); !ok {
		return false
	}
	all, _ := e.allowed(ev.Cloud.Principal)
	return !all
}

// Replay takes the stored events of a window and reports once, about the state
// after the last of them. Use it with Restore when the engine does not live
// between events.
func (e *Engine) Replay(events []event.Event) []verdict.Verdict {
	events = slices.Clone(events)
	slices.SortStableFunc(events, func(a, b event.Event) int { return a.Time.Compare(b.Time) })
	var touched []*identity
	for i := range events {
		if id, _, _ := e.record(&events[i]); id != nil && !slices.Contains(touched, id) {
			touched = append(touched, id)
		}
	}
	var out []verdict.Verdict
	for _, id := range touched {
		for _, key := range sortedKeys(id.byAddr) {
			if len(id.byAddr[key].calls) == 0 {
				continue // restored, but silent in this window
			}
			out = append(out, e.judge(id, id.byAddr[key])...)
		}
	}
	return latest(out)
}

// latest keeps the newest revision of each finding.
func latest(vs []verdict.Verdict) []verdict.Verdict {
	var out []verdict.Verdict
	for i, v := range vs {
		if !slices.ContainsFunc(vs[i+1:], func(o verdict.Verdict) bool { return o.ID == v.ID }) {
			out = append(out, v)
		}
	}
	return out
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// due limits the work for busy credentials: a long session is measured every
// few calls, and at once when something happens that no attacker does in bulk.
func (id *identity) due(c *call) bool {
	const urgent = isCredential | isGrant | isBlinding | isDimming
	return id.unread*32 >= len(id.all.calls) || c.traits&urgent != 0 ||
		id.all.last.Sub(id.readAt) >= 15*time.Second
}

// record files an event under its credential and address. It returns nil for
// events that change nothing.
func (e *Engine) record(ev *event.Event) (*identity, *session, *call) {
	if !e.Wants(*ev) {
		return nil, nil, nil
	}
	key, _ := Key(*ev)
	id := e.identities[key]
	if id != nil && ev.Time.Sub(id.all.last) > e.cfg.Window {
		e.forget(id) // the old session ended long ago
		id = nil
	}
	if id == nil {
		id = &identity{
			key: key, all: newSession(key, ev.Time), byAddr: map[string]*session{},
			ids: map[string]bool{}, marks: map[verdict.Class]*mark{},
		}
		id.elem = e.order.PushFront(id)
		e.identities[key] = id
		e.sessions++
	}
	c := newCall(ev)
	if c.at.Before(id.all.last.Add(-e.cfg.Window)) || id.all.dropped != nil && !later(c, id.all.dropped) || c.id != "" && id.ids[c.id] {
		return nil, nil, nil // too late, or a repeated delivery
	}
	e.order.MoveToFront(id.elem)
	c.agent = e.intern(clip(ev.Cloud.UserAgent, 256))
	if c.id != "" {
		id.ids[c.id] = true
	}
	id.unread++
	id.all.add(c, ev)
	e.calls++
	for _, old := range id.all.trim(e.cfg.Window, e.cfg.MaxEvents) {
		delete(id.ids, old.id)
		e.calls--
	}
	s := e.address(id, c, ev)
	e.shrink(id)
	return id, s, c
}

// address files the call under its source address.
func (e *Engine) address(id *identity, c *call, ev *event.Event) *session {
	key := clip(ev.Cloud.Account, 256) + "|" + c.addr
	s := id.byAddr[key]
	if s != nil && c.at.Sub(s.last) > e.cfg.Window {
		e.drop(id, key)
		s = nil
	}
	if s == nil {
		for k, old := range id.byAddr {
			if id.all.last.Sub(old.last) > e.cfg.Window {
				e.drop(id, k)
			}
		}
		if len(id.byAddr) >= maxAddresses {
			oldest := ""
			for k, o := range id.byAddr {
				if oldest == "" || cmp.Or(o.last.Compare(id.byAddr[oldest].last), cmp.Compare(k, oldest)) < 0 {
					oldest = k
				}
			}
			e.drop(id, oldest)
		}
		s = newSession(id.key+"|"+key, c.at)
		id.byAddr[key] = s
		e.sessions++
	}
	s.add(c, ev)
	e.calls += 1 - len(s.trim(e.cfg.Window, e.cfg.MaxEvents))
	return s
}

// shrink enforces the global limits by dropping the credentials that were not
// seen for the longest time, but never the current one.
func (e *Engine) shrink(current *identity) {
	for (e.sessions > e.cfg.MaxSessions || e.calls > 2*e.cfg.MaxTotalEvents) && e.order.Len() > 1 {
		old := e.order.Back().Value.(*identity)
		if old == current {
			return
		}
		e.forget(old)
	}
}

func (e *Engine) drop(id *identity, addr string) {
	e.calls -= len(id.byAddr[addr].calls)
	e.sessions--
	delete(id.byAddr, addr)
}

func (e *Engine) forget(id *identity) {
	for k := range id.byAddr {
		e.drop(id, k)
	}
	e.calls -= len(id.all.calls)
	e.sessions--
	e.order.Remove(id.elem)
	delete(e.identities, id.key)
}

// intern stores each user agent once. Most calls repeat a few long ones.
func (e *Engine) intern(ua string) string {
	if s, ok := e.agents[ua]; ok {
		return s
	}
	if len(e.agents) >= 4096 {
		clear(e.agents)
	}
	e.agents[ua] = ua
	return ua
}

// finding is one measured session.
type finding struct {
	s         *session
	d         score.Decision
	signals   []verdict.Signal
	metrics   verdict.Metrics
	framework *verdict.Framework
}

func (e *Engine) assess(s *session) finding {
	_, skip := e.allowed(s.who.Principal)
	signals, metrics, fw := measure(s, skip)
	return finding{s, score.Decide(signals, e.cfg.Policy, ""), signals, metrics, fw}
}

var classRank = map[verdict.Class]int{verdict.AgentActive: 1, verdict.OffensiveActivity: 2, verdict.AgenticAttack: 3}

// judge measures the address session first, because it names a place. The
// credential as a whole matters when no single address shows enough, and when a
// second address joins a finding: from then on one verdict covers them all, so
// that an attacker who rotates addresses causes neither silence nor a flood.
func (e *Engine) judge(id *identity, s *session) []verdict.Verdict {
	f := e.assess(s)
	m := id.marks[f.d.Class]
	reaches := e.reportable(id, f)
	if reaches && (m == nil || !m.whole && m.covered[s.id] && worse(m, f.d)) {
		return []verdict.Verdict{e.publish(id, f)}
	}
	if len(id.byAddr) < 2 {
		return nil
	}
	all := e.assess(id.all)
	joins := reaches && (m.whole && worse(m, f.d) || !m.whole && !m.covered[s.id])
	if joins {
		all = e.combine(all, f)
	}
	if !e.reportable(id, all) {
		return nil
	}
	if am := id.marks[all.d.Class]; am == nil || joins || worse(am, all.d) {
		return []verdict.Verdict{e.publish(id, all)}
	}
	return nil
}

// combine adds the signals of one address to the view of its credential. Calls
// from several places at once hide each other's pauses, so the common view can
// look weaker than its parts.
func (e *Engine) combine(all, part finding) finding {
	all.signals = slices.Clone(all.signals)
	for _, s := range part.signals {
		i := slices.IndexFunc(all.signals, func(o verdict.Signal) bool { return o.ID == s.ID })
		if i < 0 {
			all.signals = append(all.signals, s)
		} else if s.Strength > all.signals[i].Strength {
			all.signals[i] = s
		}
	}
	slices.SortFunc(all.signals, func(a, b verdict.Signal) int { return cmp.Compare(a.ID, b.ID) })
	all.d = score.Decide(all.signals, e.cfg.Policy, "")
	return all
}

// reportable reports whether the finding is a verdict and nothing worse is
// known about the credential.
func (e *Engine) reportable(id *identity, f finding) bool {
	if f.d.Class == "" || f.d.Class == verdict.AgentActive && !e.cfg.ReportAgentActivity {
		return false
	}
	for class := range id.marks {
		if classRank[class] > classRank[f.d.Class] {
			return false
		}
	}
	return true
}

func worse(m *mark, d score.Decision) bool {
	return d.Severity.Rank() > m.severity.Rank() || score.Percent(d.Score) >= m.score+growth
}

var titles = map[verdict.Class]string{
	verdict.AgenticAttack:     "AI agent attacking a cloud account",
	verdict.OffensiveActivity: "Offensive use of a cloud credential",
	verdict.AgentActive:       "AI agent using a cloud credential",
}

// publish builds the verdict and remembers that it was sent.
func (e *Engine) publish(id *identity, f finding) verdict.Verdict {
	d, s := f.d, f.s
	m := id.marks[d.Class]
	if m == nil {
		m = &mark{covered: map[string]bool{}, revisions: map[string]int{}}
		id.marks[d.Class] = m
	}
	pct := score.Percent(d.Score)
	if d.Severity.Rank() > m.severity.Rank() {
		m.severity = d.Severity
	}
	m.score = max(m.score, pct)
	m.covered[s.id] = true
	m.revisions[s.id]++

	who := s.who
	who.UserAgent = string(free(who.UserAgent, 256))
	if s == id.all {
		m.whole = true
		who.SourceIP = busiest(s.calls)
	}
	v := verdict.Verdict{
		ID: hashID(s.id, string(d.Class)), Revision: m.revisions[s.id], SessionID: s.id,
		Class: d.Class, Severity: d.Severity, Score: pct,
		AgentScore: score.Percent(d.Agent), OffensiveScore: score.Percent(d.Offensive),
		FirstSeen: s.first, LastSeen: s.last, EmittedAt: s.last,
		Cloud: &who, Framework: f.framework, Signals: f.signals, Metrics: f.metrics,
		Sensors: sortedKeys(s.sensors),
	}
	v.Title = titles[d.Class]
	if who.Account != "" {
		v.Title += " in " + who.Account
	}
	if f.framework != nil && d.Class == verdict.AgenticAttack {
		v.Title += " (" + f.framework.Name + ")"
	}
	v.Summary = summarise(f.signals)
	if n := addresses(s.calls); n > 1 {
		v.Summary = fmt.Sprintf("The credential was used from %d addresses. %s", n, v.Summary)
	}
	v.Finish()
	return v
}

// busiest returns the address with the most calls.
func busiest(calls []*call) string {
	count := map[string]int{}
	for _, c := range calls {
		count[c.addr]++
	}
	best := ""
	for _, a := range sortedKeys(count) {
		if a != "" && (best == "" || count[a] > count[best]) {
			best = a
		}
	}
	return best
}

func addresses(calls []*call) int {
	var s set
	for _, c := range calls {
		s.add(c.addr)
	}
	return s.len()
}

// summarise joins the strongest reasons of each axis.
func summarise(signals []verdict.Signal) string {
	top := slices.Clone(signals)
	slices.SortStableFunc(top, func(a, b verdict.Signal) int {
		return cmp.Compare(b.Weight*b.Strength, a.Weight*a.Strength)
	})
	count := map[verdict.Axis]int{}
	var parts []string
	for _, s := range top {
		if count[s.Axis] < 3 {
			count[s.Axis]++
			parts = append(parts, s.Summary)
		}
	}
	return strings.Join(parts, " ")
}
