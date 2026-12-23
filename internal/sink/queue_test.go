package sink

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/theHabesa1/syscadence/internal/verdict"
)

// fakeSink fails as long as answer says so and records what it took.
type fakeSink struct {
	mu      sync.Mutex
	answer  func(call int, batch []verdict.Verdict) error
	calls   int
	at      []time.Time
	batches []int
	got     []string
	closed  bool
}

func (f *fakeSink) Name() string { return "fake" }

func (f *fakeSink) Send(_ context.Context, batch []verdict.Verdict) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.at = append(f.at, time.Now())
	f.batches = append(f.batches, len(batch))
	var err error
	if f.answer != nil {
		err = f.answer(f.calls, batch)
	}
	for i, e := range outcomes(len(batch), err) {
		if e == nil {
			f.got = append(f.got, batch[i].ID)
		}
	}
	return err
}

func (f *fakeSink) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
	return nil
}

// seen returns when the batches came, how large they were and if Close was called.
func (f *fakeSink) seen() (at []time.Time, batches []int, closed bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.at), slices.Clone(f.batches), f.closed
}

func (f *fakeSink) taken() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.got)
}

func ids(vs []verdict.Verdict) []string {
	out := make([]string, len(vs))
	for i, v := range vs {
		out[i] = v.ID
	}
	return out
}

var errDown = &StatusError{Service: "fake", Code: 503}

func down(int, []verdict.Verdict) error { return errDown }

func checkStats(t *testing.T, q *Queue, sent, failed, spilled uint64, pending int) {
	t.Helper()
	s := q.Stats()
	if s.Sent != sent || s.Failed != failed || s.Spilled != spilled || s.Pending != pending {
		t.Errorf("stats %+v, want sent %d failed %d spilled %d pending %d", s, sent, failed, spilled, pending)
	}
}

func TestQueueBatchesAndDelivers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := &fakeSink{}
		q := NewQueue(f, QueueOptions{})
		in := verdicts(3)
		for i := range in {
			q.Add(in[i : i+1])
		}
		time.Sleep(3 * time.Second)
		if _, batches, _ := f.seen(); !slices.Equal(batches, []int{3}) {
			t.Errorf("batches %v, want one of three", batches)
		}
		checkStats(t, q, 3, 0, 0, 0)
		if err := q.Close(t.Context()); err != nil {
			t.Error(err)
		}
		if _, _, closed := f.seen(); !closed {
			t.Error("the sink was not closed")
		}
	})
}

func TestQueueFullBatchDoesNotWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := &fakeSink{}
		q := NewQueue(f, QueueOptions{BatchSize: 4, FlushInterval: time.Hour})
		q.Add(verdicts(9))
		synctest.Wait()
		if _, batches, _ := f.seen(); !slices.Equal(batches, []int{4, 4}) {
			t.Errorf("batches %v, want 4 and 4 at once", batches)
		}
		if err := q.Close(t.Context()); err != nil {
			t.Error(err)
		}
		if got := f.taken(); !slices.Equal(got, ids(verdicts(9))) {
			t.Errorf("got %v", got)
		}
	})
}

func TestQueueSeverityFilter(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := &fakeSink{}
		q := NewQueue(f, QueueOptions{MinSeverity: verdict.Medium})
		vs := verdicts(4)
		vs[0].Severity, vs[1].Severity, vs[2].Severity, vs[3].Severity = verdict.Low, verdict.Medium, verdict.Critical, "new-level"
		q.Add(vs)
		if err := q.Close(t.Context()); err != nil {
			t.Error(err)
		}
		if got := f.taken(); !slices.Equal(got, ids(vs[1:])) {
			t.Errorf("got %v", got)
		}
		checkStats(t, q, 3, 0, 0, 0)
	})
}

// The engine keeps using its slices. The queue must not see later changes.
func TestQueueKeepsItsOwnCopy(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var seen string
		f := &fakeSink{answer: func(_ int, b []verdict.Verdict) error { seen = b[0].Signals[0].ID; return nil }}
		q := NewQueue(f, QueueOptions{})
		v := verdicts(1)
		q.Add(v)
		v[0].Signals[0].ID = "changed"
		if err := q.Close(t.Context()); err != nil {
			t.Error(err)
		}
		if seen != "agent.inline_shells" {
			t.Errorf("the queue shares memory with its caller: %q", seen)
		}
	})
}

func TestQueueSpillsAndReplays(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "spill.jsonl")
		up := false
		f := &fakeSink{answer: func(int, []verdict.Verdict) error {
			if up {
				return nil
			}
			return errDown
		}}
		var reported []error
		q := NewQueue(f, QueueOptions{SpillFile: path, OnError: func(err error) { reported = append(reported, err) }})
		all := verdicts(5)
		q.Add(all[:3])
		time.Sleep(3 * time.Second)
		checkStats(t, q, 0, 0, 3, 3)
		q.Add(all[3:]) // arrives during the outage
		time.Sleep(2100 * time.Millisecond)
		checkStats(t, q, 0, 0, 5, 5)
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if n := bytes.Count(data, []byte("\n")); n != 5 {
			t.Errorf("%d lines on disk, want 5", n)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
			t.Errorf("mode %v, want 0600", info.Mode().Perm())
		}

		f.mu.Lock()
		up = true
		f.mu.Unlock()
		time.Sleep(time.Minute)
		if got := f.taken(); !slices.Equal(got, ids(all)) {
			t.Errorf("replayed %v, want %v", got, ids(all))
		}
		checkStats(t, q, 5, 0, 5, 0)
		if s := q.Stats(); s.LastError != "" {
			t.Errorf("last error stays after recovery: %q", s.LastError)
		}
		if info, err := os.Stat(path); err != nil || info.Size() != 0 {
			t.Errorf("the spill file was not emptied: %v %v", info, err)
		}
		if len(reported) == 0 || !strings.Contains(reported[0].Error(), "503") {
			t.Errorf("reported %v", reported)
		}
		if err := q.Close(t.Context()); err != nil {
			t.Error(err)
		}
	})
}

func TestQueueSurvivesRestart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "spill.jsonl")
		all := verdicts(250)
		// The receiver takes one batch and goes down.
		first := &fakeSink{answer: func(n int, _ []verdict.Verdict) error {
			if n > 1 {
				return errDown
			}
			return nil
		}}
		q := NewQueue(first, QueueOptions{SpillFile: path})
		q.Add(all)
		time.Sleep(time.Minute)
		if err := q.Close(t.Context()); err != nil {
			t.Error(err)
		}
		checkStats(t, q, 100, 0, 150, 150)

		second := &fakeSink{}
		q = NewQueue(second, QueueOptions{SpillFile: path})
		if s := q.Stats(); s.Pending != 150 {
			t.Errorf("pending after restart: %d", s.Pending)
		}
		time.Sleep(time.Second)
		if err := q.Close(t.Context()); err != nil {
			t.Error(err)
		}
		if got := append(first.taken(), second.taken()...); !slices.Equal(got, ids(all)) {
			t.Errorf("%d delivered in total, want each of the 250 once and in order", len(got))
		}
	})
}

func TestQueueBackoffAndRetryAfter(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := &fakeSink{answer: func(n int, _ []verdict.Verdict) error {
			switch n {
			case 1, 2:
				return errDown
			case 3:
				return fmt.Errorf("wrapped: %w", &StatusError{Service: "fake", Code: 429, RetryAfter: 20 * time.Minute})
			}
			return nil
		}}
		q := NewQueue(f, QueueOptions{RetryMin: 10 * time.Second, RetryMax: time.Minute})
		q.Add(verdicts(1))
		time.Sleep(time.Hour)
		at, _, _ := f.seen()
		if len(at) != 4 {
			t.Fatalf("%d attempts, want 4", len(at))
		}
		for i, r := range [][2]time.Duration{{5 * time.Second, 10 * time.Second}, {10 * time.Second, 20 * time.Second}, {20 * time.Minute, 20 * time.Minute}} {
			if gap := at[i+1].Sub(at[i]); gap < r[0] || gap > r[1] {
				t.Errorf("pause %d was %v, want %v to %v", i+1, gap, r[0], r[1])
			}
		}
		if err := q.Close(t.Context()); err != nil {
			t.Error(err)
		}
	})
}

func TestQueueRetriesOnlyWhatIsMissing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := &fakeSink{answer: func(n int, b []verdict.Verdict) error {
			if n > 1 {
				return nil
			}
			return &PartialError{Total: len(b), Items: []ItemError{
				{0, fmt.Errorf("bad: %w", ErrRejected)}, {2, errDown}, {99, errDown},
			}}
		}}
		q := NewQueue(f, QueueOptions{})
		in := verdicts(4)
		q.Add(in)
		time.Sleep(time.Minute)
		if got := f.taken(); !slices.Equal(got, []string{in[1].ID, in[3].ID, in[2].ID}) {
			t.Errorf("got %v", got)
		}
		checkStats(t, q, 3, 1, 0, 0)
		if err := q.Close(t.Context()); err != nil {
			t.Error(err)
		}
	})
}

// One verdict that the receiver refuses again and again must neither block the
// others nor stay for ever.
func TestQueueGivesUpOnOneVerdict(t *testing.T) {
	for _, spillFile := range []string{"", "spill.jsonl"} {
		synctest.Test(t, func(t *testing.T) {
			bad := verdicts(1)[0].ID
			f := &fakeSink{answer: func(_ int, b []verdict.Verdict) error {
				for i, v := range b {
					if v.ID == bad {
						return &PartialError{Total: len(b), Items: []ItemError{{i, fmt.Errorf("fake: %w", errItem)}}}
					}
				}
				return nil
			}}
			if spillFile != "" {
				spillFile = filepath.Join(t.TempDir(), spillFile)
			}
			q := NewQueue(f, QueueOptions{SpillFile: spillFile})
			q.Add(verdicts(5))
			time.Sleep(3 * time.Second)
			checkStats(t, q, 4, 0, 0, 1)
			time.Sleep(time.Hour)
			checkStats(t, q, 4, 1, 0, 0)
			if f.calls != maxItemTries {
				t.Errorf("%d attempts, want %d", f.calls, maxItemTries)
			}
			if err := q.Close(t.Context()); err != nil {
				t.Error(err)
			}
		})
	}
}

func TestQueueBoundsMemory(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := &fakeSink{answer: down}
		q := NewQueue(f, QueueOptions{MaxPending: 10})
		vs := verdicts(40)
		for i := range vs {
			vs[i].Severity = verdict.Low
		}
		vs[0].Severity = verdict.Critical
		q.Add(vs)
		s := q.Stats()
		if s.Pending != 10 || s.Failed != 30 {
			t.Errorf("stats %+v, want 10 pending and 30 lost", s)
		}
		q.mu.Lock()
		first := q.mem[0].rank
		q.mu.Unlock()
		if first != verdict.Critical.Rank() {
			t.Error("a flood of small findings pushed out the critical one")
		}
		if err := q.Close(t.Context()); err == nil || !strings.Contains(err.Error(), "10 verdicts lost") {
			t.Errorf("Close must report the loss, got %v", err)
		}
		checkStats(t, q, 0, 40, 0, 0)
	})
}

func TestQueueSpillsWhenMemoryIsFull(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "spill.jsonl")
		block := make(chan struct{})
		f := &fakeSink{}
		slow := &blockingSink{fakeSink: f, block: block}
		q := NewQueue(slow, QueueOptions{BatchSize: 5, MaxPending: 10, SpillFile: path})
		in := verdicts(60)
		for i := range in {
			q.Add(in[i : i+1])
			synctest.Wait()
		}
		if s := q.Stats(); s.Pending != 60 || s.Failed != 0 || s.Spilled == 0 {
			t.Errorf("stats %+v, want all 60 waiting and some on disk", s)
		}
		close(block)
		if err := q.Close(t.Context()); err != nil {
			t.Error(err)
		}
		if got := f.taken(); !slices.Equal(got, ids(in)) {
			t.Errorf("delivered %d in the order %v", len(got), got)
		}
	})
}

type blockingSink struct {
	*fakeSink
	block chan struct{}
}

func (b *blockingSink) Send(ctx context.Context, batch []verdict.Verdict) error {
	select {
	case <-b.block:
	case <-ctx.Done():
		return ctx.Err()
	}
	return b.fakeSink.Send(ctx, batch)
}

func TestQueueSpillLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "spill.jsonl")
		f := &fakeSink{answer: down}
		q := NewQueue(f, QueueOptions{SpillFile: path, MaxSpillBytes: 10_000, MaxPending: 10})
		in := verdicts(200)
		for i := range in {
			q.Add(in[i : i+1])
			time.Sleep(3 * time.Second)
		}
		s := q.Stats()
		if s.Failed == 0 || s.Sent != 0 || s.Pending+int(s.Failed) != 200 {
			t.Errorf("stats %+v do not add up to 200", s)
		}
		if info, err := os.Stat(path); err != nil || info.Size() > 10_000 {
			t.Errorf("spill file: %v %v", info, err)
		}
		if err := q.Close(t.Context()); err == nil {
			t.Error("Close must report the loss")
		}
	})
}

func TestQueueCloseIsBoundedByContext(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "spill.jsonl")
		slow := &blockingSink{fakeSink: &fakeSink{}, block: make(chan struct{})}
		q := NewQueue(slow, QueueOptions{SpillFile: path})
		q.Add(verdicts(7))
		time.Sleep(3 * time.Second) // an attempt is running
		q.Add(verdicts(2))
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		start := time.Now()
		if err := q.Close(ctx); err != nil {
			t.Error(err)
		}
		if d := time.Since(start); d > 11*time.Second {
			t.Errorf("Close took %v", d)
		}
		checkStats(t, q, 0, 0, 9, 9)
	})
}

func TestQueueAfterClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		q := NewQueue(&fakeSink{}, QueueOptions{})
		if err := errors.Join(q.Close(t.Context()), q.Close(t.Context())); err != nil {
			t.Error(err)
		}
		q.Add(verdicts(2))
		checkStats(t, q, 0, 2, 0, 0)
	})
}

func TestQueueSkipsDamagedLines(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "spill.jsonl")
		good, err := marshal(verdicts(1)[0])
		if err != nil {
			t.Fatal(err)
		}
		long := bytes.Repeat([]byte("x"), maxQueued+100)
		content := slices.Concat([]byte("not json\n"), long, []byte("\n"), good, []byte("\n"), good[:len(good)/2]) // cut off by a crash
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
		f := &fakeSink{}
		q := NewQueue(f, QueueOptions{SpillFile: path})
		q.Add(verdicts(2)[1:])
		time.Sleep(time.Minute)
		checkStats(t, q, 2, 3, 0, 0)
		if err := q.Close(t.Context()); err != nil {
			t.Error(err)
		}
	})
}

func TestQueueWithoutUsableSpillFile(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var reported []error
		f := &fakeSink{}
		q := NewQueue(f, QueueOptions{SpillFile: t.TempDir(), OnError: func(err error) { reported = append(reported, err) }})
		q.Add(verdicts(1))
		if err := q.Close(t.Context()); err != nil {
			t.Error(err)
		}
		if len(reported) != 1 || !strings.Contains(reported[0].Error(), "not a regular file") {
			t.Errorf("reported %v", reported)
		}
		checkStats(t, q, 1, 0, 0, 0)
	})
}

func TestQueueStatsJSON(t *testing.T) {
	data, err := json.Marshal(QueueStats{Name: "x", Sent: 1, Failed: 2, Spilled: 3, Pending: 4})
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"name":"x","sent":1,"failed":2,"spilled":3,"pending":4}`; string(data) != want {
		t.Errorf("%s, want %s", data, want)
	}
}

func TestQueueConcurrentUse(t *testing.T) {
	f := &fakeSink{answer: func(n int, _ []verdict.Verdict) error {
		if n%3 == 0 {
			return errDown
		}
		return nil
	}}
	q := NewQueue(f, QueueOptions{
		SpillFile: filepath.Join(t.TempDir(), "s"), BatchSize: 7, MaxPending: 20,
		FlushInterval: time.Millisecond, RetryMin: time.Millisecond, RetryMax: 2 * time.Millisecond,
		OnError: func(error) {},
	})
	in := verdicts(20)
	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() {
			for i := range in {
				q.Add(in[i : i+1])
				_ = q.Stats()
			}
		})
	}
	wg.Wait()
	deadline := time.Now().Add(20 * time.Second)
	for q.Stats().Pending > 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	checked := q.Stats()
	if checked.Sent != 200 || checked.Failed != 0 {
		t.Errorf("stats %+v, want 200 sent", checked)
	}
	if err := q.Close(t.Context()); err != nil {
		t.Error(err)
	}
}
