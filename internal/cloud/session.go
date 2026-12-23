package cloud

import (
	"cmp"
	"container/list"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"
	"time"

	"github.com/theHabesa1/syscadence/internal/event"
	"github.com/theHabesa1/syscadence/internal/verdict"
)

// maxAddresses bounds the address sessions of one credential. The view of the
// credential as a whole still counts the calls from further addresses.
const maxAddresses = 256

// call is the part of one API call that the measurements need.
type call struct {
	at       time.Time
	id       string
	label    string // service:Action
	service  string // shares memory with label
	action   string // shares memory with label
	resource string
	code     string // error code as logged
	agent    string // user agent
	addr     string
	traits   trait
	outcome  outcome
	shown    text // see describe
}

func (c *call) name() string { return c.label }

func newCall(ev *event.Event) *call {
	service, action, traits := normalise(ev.Cloud)
	service, action = token(service, 64), token(action, 128)
	label := service + ":" + action
	return &call{
		at: ev.Time.UTC(), id: clip(ev.Cloud.EventID, 128),
		label: label, service: label[:len(service)], action: label[len(service)+1:],
		resource: clip(ev.Cloud.Resource, 256), code: token(ev.Cloud.ErrorCode, 64),
		addr: clip(ev.Cloud.SourceIP, 64), traits: traits, outcome: judgeError(ev.Cloud.ErrorCode),
	}
}

// session is the recent activity of one view: a credential from one address, or
// a credential from anywhere.
type session struct {
	id      string
	who     event.Cloud // identity fields of the latest call
	calls   []*call     // ordered by time, then by event id
	first   time.Time
	last    time.Time
	dropped *call  // the newest call that was dropped to save memory
	opener  string // the identity check that opened the session
	trimmed bool   // the start of the session is no longer in calls
	sensors map[string]bool
}

func newSession(key string, at time.Time) *session {
	return &session{id: hashID(key, at.UTC().Format(time.RFC3339Nano)), first: at, last: at, sensors: map[string]bool{}}
}

// add inserts the call at its place in time. Logs arrive late and out of order.
func (s *session) add(c *call, ev *event.Event) {
	i := len(s.calls)
	for i > 0 && later(s.calls[i-1], c) {
		i--
	}
	s.calls = slices.Insert(s.calls, i, c)
	if c.at.Before(s.first) {
		s.first = c.at
	}
	if !c.at.Before(s.last) {
		s.last = c.at
		s.who = identityOf(ev.Cloud)
	}
	if ev.Sensor != "" && len(s.sensors) < 8 {
		s.sensors[clip(ev.Sensor, 32)] = true
	}
	if !s.trimmed {
		s.opener = opener(s.calls)
	}
}

// later orders calls. Times have one-second resolution, so ties are broken by
// event id: the result must not depend on the order of delivery.
func later(a, b *call) bool {
	return cmp.Or(a.at.Compare(b.at), cmp.Compare(a.id, b.id)) > 0
}

// opener looks for an identity check among the first calls. Several first calls
// can share one second.
func opener(calls []*call) string {
	for i, c := range calls {
		if i >= 3 && c.at.After(calls[0].at) {
			break
		}
		if c.traits&isIdentity != 0 {
			return c.name()
		}
	}
	return ""
}

// trim drops calls that are older than the window or too many, and returns them.
func (s *session) trim(window time.Duration, limit int) []*call {
	cutoff := s.last.Add(-window)
	n := 0
	for n < len(s.calls) && s.calls[n].at.Before(cutoff) {
		n++
	}
	if over := len(s.calls) - limit; over > n {
		n = over
		s.dropped = s.calls[n-1]
	}
	if n == 0 {
		return nil
	}
	dropped := slices.Clone(s.calls[:n])
	s.calls = slices.Delete(s.calls, 0, n)
	s.trimmed = true
	return dropped
}

// identity is everything known about one credential.
type identity struct {
	key    string
	all    *session            // every address together
	byAddr map[string]*session // key: account and address
	ids    map[string]bool     // event ids of the calls in all
	marks  map[verdict.Class]*mark
	elem   *list.Element
	unread int // calls since the last measurement
	readAt time.Time
}

// mark remembers what was reported for one class, so that a finding is repeated
// only when it gets worse.
type mark struct {
	severity verdict.Severity
	score    int
	// covered lists the address sessions whose share in the finding is known.
	covered map[string]bool
	// whole is set once the credential view was reported. It speaks for every
	// address, also for later ones.
	whole bool
	// revisions counts the verdicts per session id.
	revisions map[string]int
}

func identityOf(c *event.Cloud) event.Cloud {
	return event.Cloud{
		Provider: clip(c.Provider, 32), Account: clip(c.Account, 256), Region: clip(c.Region, 64),
		Principal: clip(c.Principal, 512), Credential: clip(c.Credential, 256),
		SourceIP: clip(c.SourceIP, 64), UserAgent: clip(c.UserAgent, 256),
	}
}

// Key returns the identifier of the credential behind an event, and false when
// the event cannot be tied to a caller. All events with the same key are judged
// together; a store that feeds Replay can use it as the partition key.
func Key(ev event.Event) (string, bool) {
	c := ev.Cloud
	if ev.Kind != event.KindCloudAPI || c == nil || c.Action == "" || c.ByService || ev.Time.IsZero() {
		return "", false
	}
	provider := clip(c.Provider, 32)
	if c.Credential != "" {
		return provider + "|" + clip(c.Credential, 256), true
	}
	if c.Principal != "" && !anonymous(c.Principal) {
		return provider + "|" + clip(c.Principal, 512), true
	}
	if c.SourceIP == "" {
		return "", false
	}
	// Callers without an identity have only their address in common.
	return provider + "|anonymous|" + clip(c.Account, 256) + "|" + clip(c.SourceIP, 64), true
}

func anonymous(principal string) bool {
	return strings.HasPrefix(strings.ToLower(principal), "anonymous")
}

// clip shortens s to n bytes at a character boundary. The copy frees the rest.
func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.Clone(strings.ToValidUTF8(s[:n], ""))
}

func hashID(parts ...string) string {
	h := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(h[:12])
}
