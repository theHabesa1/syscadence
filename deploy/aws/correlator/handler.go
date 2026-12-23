package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/theHabesa1/syscadence/internal/cloud"
	"github.com/theHabesa1/syscadence/internal/event"
	"github.com/theHabesa1/syscadence/internal/source/cloudtrail"
	"github.com/theHabesa1/syscadence/internal/verdict"
)

const (
	writers = 8 // parallel event writes
	judges  = 4 // parallel sessions
	// leaseTime is longer than one invocation may run and shorter than the
	// visibility timeout of the queue: after a crash, the next delivery of the
	// message finds the lease expired.
	leaseTime = 90 * time.Second
	attempts  = 4
)

// correlator is the Lambda function: it stores events, rebuilds the window of
// each credential, and delivers what is new.
type correlator struct {
	cfg     cloud.Config
	filter  *cloud.Engine // only for Wants
	store   *store
	deliver *deliverer
	log     *slog.Logger
	now     func() time.Time
	pause   func(context.Context, time.Duration) error
}

type sqsEvent struct {
	Records []struct {
		MessageID string `json:"messageId"`
		Body      string `json:"body"`
	} `json:"Records"`
}

// batchResponse lists the messages that SQS must deliver again. It works only
// with ReportBatchItemFailures in the event source mapping.
type batchResponse struct {
	Failures []batchFailure `json:"batchItemFailures"`
}

type batchFailure struct {
	ID string `json:"itemIdentifier"`
}

// work is the part of a batch that belongs to one credential.
type work struct {
	key      string
	newest   time.Time
	messages []string
}

type stored struct {
	message, key string
	ev           event.Event
}

func (c *correlator) handle(ctx context.Context, payload []byte) (any, error) {
	var in sqsEvent
	if err := json.Unmarshal(payload, &in); err != nil {
		return nil, errors.New("the event is not an SQS batch")
	}
	var (
		mu     sync.Mutex
		failed = map[string]bool{}
	)
	fail := func(messages ...string) {
		mu.Lock()
		defer mu.Unlock()
		for _, m := range messages {
			failed[m] = true
		}
	}

	var todo []stored
	decoder := cloudtrail.New()
	for _, r := range in.Records {
		events, err := decoder.Decode([]byte(r.Body))
		if err != nil {
			// It ends in the dead-letter queue, where the alarm shows it. The
			// error can hold input and is not logged.
			c.log.Error("message cannot be decoded", "message", r.MessageID)
			fail(r.MessageID)
			continue
		}
		for _, ev := range events {
			if key, ok := cloud.Key(ev); ok && c.filter.Wants(ev) {
				todo = append(todo, stored{r.MessageID, key, ev})
			}
		}
	}

	parallel(writers, todo, func(s stored) {
		if err := c.store.putEvent(ctx, s.key, s.ev); err != nil {
			c.log.Error("event not stored", "message", s.message, "error", err)
			fail(s.message)
		}
	})

	var sessions []*work
	for _, s := range todo {
		if failed[s.message] {
			continue
		}
		i := slices.IndexFunc(sessions, func(w *work) bool { return w.key == s.key })
		if i < 0 {
			sessions = append(sessions, &work{key: s.key})
			i = len(sessions) - 1
		}
		w := sessions[i]
		if s.ev.Time.After(w.newest) {
			w.newest = s.ev.Time
		}
		w.messages = append(w.messages, s.message)
	}
	parallel(judges, sessions, func(w *work) {
		if err := c.judge(ctx, w); err != nil {
			// The key holds an access key id, which is not a secret, but the log
			// does not need it.
			c.log.Error("session not finished", "messages", len(w.messages), "error", err)
			fail(w.messages...)
		}
	})

	out := batchResponse{Failures: []batchFailure{}}
	for _, r := range in.Records {
		if failed[r.MessageID] {
			out.Failures = append(out.Failures, batchFailure{r.MessageID})
		}
	}
	return out, nil
}

// parallel runs f for every item, n at a time.
func parallel[T any](n int, items []T, f func(T)) {
	slots := make(chan struct{}, n)
	var wg sync.WaitGroup
	for _, it := range items {
		slots <- struct{}{}
		wg.Go(func() {
			defer func() { <-slots }()
			f(it)
		})
	}
	wg.Wait()
}

var errBusy = errors.New("another function is delivering for this session")

// judge rebuilds one session and reports what is new. A state changed by another
// function at the same time makes it start again.
func (c *correlator) judge(ctx context.Context, w *work) error {
	var err error
	for i := range attempts {
		if i > 0 {
			if c.pause(ctx, time.Duration(i)*250*time.Millisecond) != nil {
				return err
			}
		}
		err = c.judgeOnce(ctx, w)
		if !errors.Is(err, errConflict) && !errors.Is(err, errBusy) {
			return err
		}
	}
	return err
}

func (c *correlator) judgeOnce(ctx context.Context, w *work) error {
	rec, err := c.store.load(ctx, w.key)
	if err != nil {
		return err
	}
	if len(rec.outbox) > 0 && c.now().Before(rec.lease) {
		return errBusy
	}
	events, err := c.store.events(ctx, w.key, w.newest.Add(-c.store.window))
	if err != nil {
		return err
	}
	engine := cloud.New(c.cfg)
	if len(rec.state.Marks) > 0 {
		engine.Restore(rec.state)
	}
	fresh := engine.Replay(events)
	state, reported := engine.Snapshot(w.key)
	if !reported {
		state = cloud.State{Key: w.key}
	}

	outbox := rec.outbox // left behind by a function that was stopped
	for _, v := range fresh {
		v.EmittedAt = c.now().UTC()
		if to := c.deliver.receivers(v); len(to) > 0 {
			outbox = queue(outbox, v, to)
		}
	}
	if len(fresh) == 0 && len(outbox) == 0 {
		// Keep a reported session alive, so that hours of further activity do
		// not look like a new one.
		if reported && state.Whole.Last.Sub(rec.state.Whole.Last) > c.store.window/3 {
			rec.state = state
			if err := c.store.save(ctx, w.key, &rec, c.now()); err != nil && !errors.Is(err, errConflict) {
				return err
			}
		}
		return nil
	}

	// The verdicts are stored before they are sent. From here on, only the
	// function that holds the lease sends them.
	rec.state, rec.outbox, rec.lease = state, outbox, c.now().Add(leaseTime)
	if err := c.store.save(ctx, w.key, &rec, c.now()); err != nil {
		return err
	}
	var problem error
	rec.outbox, problem = c.flush(ctx, outbox)
	rec.lease = time.UnixMilli(0)
	if err := c.store.save(ctx, w.key, &rec, c.now()); err != nil {
		// The lease ran out and somebody else took over.
		return errors.Join(problem, fmt.Errorf("outbox not cleared: %w", ignoreConflict(err)))
	}
	return problem
}

// queue adds a verdict to the outbox. It replaces an older revision that still
// waits there, so a receiver that is down for hours cannot make the item grow
// without limit.
func queue(outbox []pending, v verdict.Verdict, to []string) []pending {
	i := slices.IndexFunc(outbox, func(p pending) bool { return p.Verdict.ID == v.ID })
	if i < 0 {
		return append(outbox, pending{v, to})
	}
	for _, old := range outbox[i].To {
		if !slices.Contains(to, old) {
			to = append(to, old)
		}
	}
	outbox[i] = pending{v, to}
	return outbox
}

// ignoreConflict hides errConflict from the retry loop: starting again would
// send the same verdicts a second time.
func ignoreConflict(err error) error {
	if errors.Is(err, errConflict) {
		return errors.New("the session was taken over")
	}
	return err
}

// flush sends the outbox and returns what could not be sent.
func (c *correlator) flush(ctx context.Context, outbox []pending) (rest []pending, err error) {
	for _, p := range outbox {
		var left []string
		rejected := 0
		for _, to := range p.To {
			e := c.deliver.send(ctx, to, p.Verdict)
			var api *apiError
			if errors.As(e, &api) && api.rejected() {
				// Waiting would not help and would block the session.
				rejected++
				c.log.Error("verdict rejected by a receiver", "id", p.Verdict.ID, "receiver", to, "error", e)
			} else if e != nil {
				left = append(left, to)
				err = errors.Join(err, e)
			}
		}
		if len(left) > 0 {
			rest = append(rest, pending{p.Verdict, left})
			continue
		}
		if rejected < len(p.To) {
			c.logVerdict(p.Verdict)
		}
	}
	return rest, err
}

// logVerdict writes one line per delivered verdict, for metric filters and for
// subscribers of the log group.
func (c *correlator) logVerdict(v verdict.Verdict) {
	c.log.Info("verdict delivered", "id", v.ID, "revision", v.Revision,
		"class", string(v.Class), "severity", string(v.Severity), "score", v.Score)
}
