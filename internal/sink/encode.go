package sink

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/theHabesa1/syscadence/internal/verdict"
)

// marshal encodes without escaping <, > and &. Command lines are full of them,
// and an analyst who searches a raw log for "2>&1" must find it.
func marshal(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), nil
}

// unencodable wraps an encoding error. A date after the year 9999 causes one,
// and no retry will help.
func unencodable(err error) error {
	return fmt.Errorf("%w: cannot be encoded: %v", ErrRejected, err)
}

// envelope describes how a receiver wants a list of items.
type envelope struct {
	open, close string // JSON around the comma-separated items
	maxItems    int
	maxBytes    int
}

// chunk is the content of one request: encoded items and their positions in the
// batch.
type chunk struct {
	env   envelope
	items [][]byte
	index []int
	size  int // bytes of body
}

func (c *chunk) add(item []byte, i int) {
	if len(c.items) == 0 {
		c.size = len(c.env.open) + len(c.env.close)
	} else {
		c.size++ // the comma
	}
	c.items = append(c.items, item)
	c.index = append(c.index, i)
	c.size += len(item)
}

func (c *chunk) body() []byte {
	b := make([]byte, 0, c.size)
	b = append(b, c.env.open...)
	for i, item := range c.items {
		if i > 0 {
			b = append(b, ',')
		}
		b = append(b, item...)
	}
	return append(b, c.env.close...)
}

func (c *chunk) halves() (a, b *chunk) {
	a, b = &chunk{env: c.env}, &chunk{env: c.env}
	for i, item := range c.items {
		if i < len(c.items)/2 {
			a.add(item, c.index[i])
		} else {
			b.add(item, c.index[i])
		}
	}
	return a, b
}

// split encodes n items and packs them into as few requests as the limits
// allow. Items that cannot be sent at all are returned as failures.
func (e envelope) split(n int, encode func(i int) ([]byte, error)) ([]*chunk, []ItemError) {
	var (
		chunks []*chunk
		failed []ItemError
	)
	cur := &chunk{env: e}
	for i := range n {
		item, err := encode(i)
		if err != nil {
			failed = append(failed, ItemError{i, err})
			continue
		}
		if len(e.open)+len(item)+len(e.close) > e.maxBytes {
			failed = append(failed, ItemError{i, fmt.Errorf("%w: %d bytes is more than one request can hold", ErrRejected, len(item))})
			continue
		}
		if len(cur.items) > 0 && (len(cur.items) >= e.maxItems || cur.size+1+len(item) > e.maxBytes) {
			chunks = append(chunks, cur)
			cur = &chunk{env: e}
		}
		cur.add(item, i)
	}
	if len(cur.items) > 0 {
		chunks = append(chunks, cur)
	}
	return chunks, failed
}

// maxBisections bounds the extra requests that one Send spends on finding out
// which verdict of a refused request is the bad one. Finding one among a
// hundred takes seven.
const maxBisections = 24

var errTooManyRejections = errors.New("postponed: the receiver refused too many requests in a row")

// sendChunks posts each chunk and reports exactly which verdicts are missing at
// the receiver.
//
// Most receivers refuse a whole request because of one invalid record. A refused
// chunk is therefore cut in half and sent again until the bad record is alone:
// otherwise one odd verdict would take its neighbours with it. After a temporary
// failure the remaining chunks are not tried: the receiver is unavailable, and
// the caller will come back.
func sendChunks(ctx context.Context, total int, chunks []*chunk, failed []ItemError, post func(context.Context, *chunk) error) error {
	fail := func(cs []*chunk, err error) {
		for _, c := range cs {
			for _, i := range c.index {
				failed = append(failed, ItemError{i, err})
			}
		}
	}
	for bisections := 0; len(chunks) > 0; {
		c := chunks[0]
		err := post(ctx, c)
		var pe *PartialError
		switch {
		case err == nil:
		case errors.As(err, &pe):
			for _, it := range pe.Items {
				if it.Index >= 0 && it.Index < len(c.index) {
					failed = append(failed, ItemError{c.index[it.Index], it.Err})
				}
			}
		case !errors.Is(err, ErrRejected):
			fail(chunks, err)
			return partial(total, failed)
		case len(c.index) == 1:
			fail(chunks[:1], err)
		case bisections >= maxBisections:
			fail(chunks, errTooManyRejections)
			return partial(total, failed)
		default:
			bisections++
			a, b := c.halves()
			chunks = append([]*chunk{a, b}, chunks[1:]...)
			continue
		}
		chunks = chunks[1:]
	}
	return partial(total, failed)
}

// omitted replaces evidence that did not fit.
const omitted = "[left out: the record is too large for the receiver]"

// fit encodes v in at most limit bytes. It leaves out detail step by step, the
// least useful first, so that a verdict with huge command lines still arrives.
// It works on a copy.
func fit(v verdict.Verdict, limit int) (verdict.Verdict, []byte, error) {
	steps := []func(*verdict.Verdict){
		func(*verdict.Verdict) {},
		shortenRoot,
		func(v *verdict.Verdict) { shortenEvidence(v, 2, 200) },
		func(v *verdict.Verdict) { shortenEvidence(v, 0, 0) },
		essentials,
	}
	size := 0
	for _, step := range steps {
		step(&v)
		data, err := marshal(v)
		if err != nil {
			return v, nil, unencodable(err)
		}
		if size = len(data); size <= limit {
			return v, data, nil
		}
	}
	return v, nil, fmt.Errorf("%w: %d bytes, the receiver takes %d", ErrRejected, size, limit)
}

func shortenRoot(v *verdict.Verdict) {
	if v.Root == nil {
		return
	}
	root := *v.Root
	root.Parent, root.EnvTags = nil, nil
	if line := root.CommandLine(); line != clip(line, 2000) {
		root.Argv, root.ArgvTruncated = []string{clip(line, 2000)}, true
	}
	v.Root = &root
}

func shortenEvidence(v *verdict.Verdict, keep, runes int) {
	v.Signals = slices.Clone(v.Signals)
	for i := range v.Signals {
		s := &v.Signals[i]
		if len(s.Evidence) == 0 {
			continue
		}
		short := make([]string, 0, keep+1)
		for _, e := range s.Evidence[:min(keep, len(s.Evidence))] {
			short = append(short, clip(e, runes))
		}
		if len(s.Evidence) > keep {
			short = append(short, omitted)
		}
		s.Evidence = short
	}
}

// essentials keeps what a rule and a first look need. Only a hostile input gets
// this far, for example one with a host name of a megabyte.
func essentials(v *verdict.Verdict) {
	const field = 256
	v.Title, v.Summary = clip(v.Title, field), clip(v.Summary, 1000)
	v.ID, v.SessionID, v.Version = clip(v.ID, field), clip(v.SessionID, field), clip(v.Version, field)
	v.HostRole = clip(v.HostRole, field)
	v.Host.Name, v.Host.ID = clip(v.Host.Name, field), clip(v.Host.ID, field)
	v.Host.IP, v.Host.OS = clip(v.Host.IP, field), clip(v.Host.OS, field)
	if v.Root != nil {
		r := *v.Root
		line := clip(r.CommandLine(), field)
		r.Argv, r.ArgvTruncated, r.Stdio = []string{line}, true, nil
		r.Comm, r.Exe, r.Cwd, r.User = clip(r.Comm, field), clip(r.Exe, field), clip(r.Cwd, field), clip(r.User, field)
		r.UniqueID, r.ParentUniqueID, r.Container = clip(r.UniqueID, field), clip(r.ParentUniqueID, field), nil
		v.Root = &r
	}
	if v.Container != nil {
		c := *v.Container
		c.ID, c.Name, c.Image, c.Pod = clip(c.ID, field), clip(c.Name, field), clip(c.Image, field), clip(c.Pod, field)
		v.Container = &c
	}
	if v.Cloud != nil {
		c := *v.Cloud
		for _, s := range []*string{&c.Provider, &c.Account, &c.Region, &c.Principal, &c.Credential, &c.SourceIP, &c.UserAgent, &c.Service, &c.Action, &c.ErrorCode, &c.Resource, &c.EventID} {
			*s = clip(*s, field)
		}
		v.Cloud = &c
	}
	if v.Framework != nil {
		f := *v.Framework
		f.Name, f.Confidence, f.Evidence = clip(f.Name, field), clip(f.Confidence, field), ""
		v.Framework = &f
	}
	v.Signals = slices.Clone(v.Signals[:min(len(v.Signals), 32)])
	for i := range v.Signals {
		s := &v.Signals[i]
		s.ID, s.Summary, s.Evidence, s.Attack = clip(s.ID, field), clip(s.Summary, field), nil, nil
	}
	v.Attack = v.Attack[:min(len(v.Attack), 32)]
	v.Metrics.Tools, v.Metrics.ToolClasses, v.Metrics.SecretKinds, v.Metrics.LLMEndpoints = nil, nil, nil, nil
	v.Sensors = nil
}

// clip shortens s to at most max runes.
func clip(s string, max int) string {
	if len(s) <= max {
		return s
	}
	n := 0
	for i := range s {
		if n == max {
			return s[:i]
		}
		n++
	}
	return s
}

// clipBytes shortens s to at most max bytes without cutting a rune.
func clipBytes(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return strings.ToValidUTF8(s[:max], "")
}

// emitted returns the time of the verdict itself. It must not depend on the
// clock while sending: receivers compare it to find duplicates.
func emitted(v verdict.Verdict) time.Time {
	for _, t := range []time.Time{v.EmittedAt, v.LastSeen, v.FirstSeen} {
		if !t.IsZero() {
			return t.UTC()
		}
	}
	return time.Unix(0, 0).UTC()
}

// revisionKey identifies one revision of one verdict.
func revisionKey(v verdict.Verdict) string {
	return fmt.Sprintf("%s-r%d", clipBytes(v.ID, 200), v.Revision)
}

// validIP returns ip in its canonical form, or "". Several receivers refuse a
// whole request because of one malformed address.
func validIP(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ""
	}
	return a.WithZone("").String()
}

// put sets a key only when the value says something.
func put(m map[string]any, key, value string) {
	if value != "" {
		m[key] = value
	}
}
