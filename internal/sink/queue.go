package sink

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/theHabesa1/syscadence/internal/verdict"
)

// QueueOptions tune a Queue. The zero value is safe to use.
type QueueOptions struct {
	// MinSeverity leaves out less severe verdicts. Empty lets everything pass.
	MinSeverity verdict.Severity
	// BatchSize is the most verdicts given to the sink at once. Default 100.
	BatchSize int
	// MaxPending and MaxPendingBytes bound the memory. Default 10,000 verdicts
	// and 32 MiB.
	MaxPending      int
	MaxPendingBytes int
	// FlushInterval is how long the first verdict waits for company. Default 2 s.
	FlushInterval time.Duration
	// SendTimeout bounds one attempt, with the retries inside the sink. Default
	// 2 minutes.
	SendTimeout time.Duration
	// RetryMin and RetryMax bound the pause after a failed attempt. It doubles
	// each time, unless the receiver asks for more. Default 5 s and 5 minutes.
	RetryMin, RetryMax time.Duration
	// SpillFile keeps waiting verdicts on disk while the receiver is down and
	// when the queue is closed. Empty means memory only.
	SpillFile string
	// MaxSpillBytes bounds the spill file. Default 256 MiB.
	MaxSpillBytes int64
	// OnError is told about every failed delivery, for logging. The errors hold
	// no secrets. It is called from the goroutine of the queue or of Add and must
	// not block. It may be nil.
	OnError func(error)
}

func (o QueueOptions) withDefaults() QueueOptions {
	def := func(v *int, d int) {
		if *v <= 0 {
			*v = d
		}
	}
	defTime := func(v *time.Duration, d time.Duration) {
		if *v <= 0 {
			*v = d
		}
	}
	def(&o.BatchSize, 100)
	def(&o.MaxPending, 10_000)
	def(&o.MaxPendingBytes, 32<<20)
	defTime(&o.FlushInterval, 2*time.Second)
	defTime(&o.SendTimeout, 2*time.Minute)
	defTime(&o.RetryMin, 5*time.Second)
	defTime(&o.RetryMax, 5*time.Minute)
	o.RetryMax = max(o.RetryMax, o.RetryMin)
	if o.MaxSpillBytes <= 0 {
		o.MaxSpillBytes = 256 << 20
	}
	return o
}

// QueueStats are the counters of a Queue. Every verdict that passed the
// severity filter is in exactly one of Sent, Failed and Pending.
type QueueStats struct {
	Name string `json:"name"`
	// Sent counts verdicts that the receiver accepted.
	Sent uint64 `json:"sent"`
	// Failed counts verdicts that are lost: refused for good, or dropped because
	// neither memory nor disk had room.
	Failed uint64 `json:"failed"`
	// Spilled counts how many times a verdict was written to the spill file.
	Spilled uint64 `json:"spilled"`
	// Pending counts verdicts that are waiting, in memory or on disk. It includes
	// what an earlier run left in the spill file.
	Pending int `json:"pending"`
	// LastError is the most recent failure. It is empty after a delivery without
	// one.
	LastError string `json:"last_error,omitempty"`
}

const (
	// maxQueued is the largest encoded verdict that the queue holds. Bigger ones
	// lose detail.
	maxQueued = 256 << 10
	// maxBatchBytes bounds the memory of one attempt.
	maxBatchBytes = 8 << 20
	// maxItemTries is how often a verdict is offered to a receiver that takes
	// the others in the same request.
	maxItemTries = 8
	// closeGrace is how long Close waits for a sink that ignores its context.
	closeGrace = 5 * time.Second
)

// item is a waiting verdict. It is kept in encoded form: the engine goes on
// using the slices inside a verdict after handing it over, and the encoded size
// is what the memory limit counts.
type item struct {
	data  []byte
	rank  int
	tries int
}

// Queue delivers verdicts in the background. It collects them into batches,
// retries while the receiver is down, bounds its memory and keeps verdicts on
// disk in the meantime.
//
// Delivery is at least once. After a crash or a lost answer a verdict can
// arrive twice, with the same ID and revision.
type Queue struct {
	sink   Sink
	o      QueueOptions
	ctx    context.Context
	cancel context.CancelFunc
	wake   chan struct{} // holds one token: there is work
	stop   chan struct{} // closed by Close
	done   chan struct{} // closed when run has returned

	mu       sync.Mutex
	mem      []item // oldest first
	memBytes int
	inFlight int // taken out of mem and being sent
	spill    *spill
	closed   bool
	stats    QueueStats
	errs     []error // to be reported once mu is free
}

// NewQueue starts a queue in front of s. Close it to deliver or save what is
// left. If the spill file cannot be used, the queue works from memory and
// reports the problem through OnError and Stats.
func NewQueue(s Sink, o QueueOptions) *Queue {
	q := &Queue{
		sink: s, o: o.withDefaults(),
		wake: make(chan struct{}, 1), stop: make(chan struct{}), done: make(chan struct{}),
	}
	q.stats.Name = s.Name()
	q.ctx, q.cancel = context.WithCancel(context.Background())
	if o.SpillFile != "" {
		sp, err := openSpill(o.SpillFile, q.o.MaxSpillBytes)
		if err != nil {
			q.errs = append(q.errs, fmt.Errorf("%s: spill file not usable, verdicts wait in memory only: %w", s.Name(), err))
			q.stats.LastError = q.errs[0].Error()
		} else {
			q.spill = sp
		}
	}
	q.report()
	go q.run()
	return q
}

// Add accepts verdicts for delivery. It never waits for the network. It writes
// to the spill file only when the memory limit is reached.
func (q *Queue) Add(vs []verdict.Verdict) {
	defer q.report()
	items := make([]item, 0, len(vs))
	var failed []error
	for _, v := range vs {
		// A severity that we do not know passes: losing a verdict silently is
		// worse than one too many.
		if rank := v.Severity.Rank(); rank > 0 && rank < q.o.MinSeverity.Rank() {
			continue
		}
		_, data, err := fit(v, maxQueued)
		if err != nil {
			failed = append(failed, err)
			continue
		}
		items = append(items, item{data: data, rank: v.Severity.Rank()})
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	for _, err := range failed {
		q.lose(1, err)
	}
	if len(items) == 0 {
		return
	}
	if q.closed {
		q.lose(len(items), ErrClosed)
		return
	}
	for _, it := range items {
		q.mem = append(q.mem, it)
		q.memBytes += len(it.data)
	}
	q.enforceLimits()
	q.signal()
}

// signal tells run that there is work.
func (q *Queue) signal() {
	select {
	case q.wake <- struct{}{}:
	default:
	}
}

// lose counts verdicts that will never arrive. The caller holds mu.
func (q *Queue) lose(n int, err error) {
	q.stats.Failed += uint64(n)
	q.note(fmt.Errorf("%s: %d verdicts lost: %w", q.stats.Name, n, err))
}

// note remembers an error for report. The caller holds mu.
func (q *Queue) note(err error) {
	q.stats.LastError = err.Error()
	if q.o.OnError != nil && len(q.errs) < 100 {
		q.errs = append(q.errs, err)
	}
}

// report passes errors on. The caller must not hold mu, because OnError may ask
// for the counters.
func (q *Queue) report() {
	q.mu.Lock()
	errs := q.errs
	q.errs = nil
	q.mu.Unlock()
	if q.o.OnError == nil {
		return
	}
	for _, err := range errs {
		q.o.OnError(err)
	}
}

func (q *Queue) overLimit() bool {
	return len(q.mem) > q.o.MaxPending || q.memBytes > q.o.MaxPendingBytes
}

var errNoRoom = errors.New("too many verdicts are waiting")

// enforceLimits moves everything to disk when memory is full. Without a disk it
// drops the least severe verdicts first and the oldest among them: somebody who
// floods the sensor with small findings must not push out the serious one. The
// caller holds mu.
func (q *Queue) enforceLimits() {
	if !q.overLimit() {
		return
	}
	if q.spillMemory() {
		return
	}
	lost := 0
	for rank := 0; rank <= verdict.Critical.Rank() && q.overLimit(); rank++ {
		kept := q.mem[:0]
		for _, it := range q.mem {
			if it.rank <= rank && (len(q.mem)-lost > q.o.MaxPending || q.memBytes > q.o.MaxPendingBytes) {
				q.memBytes -= len(it.data)
				lost++
				continue
			}
			kept = append(kept, it)
		}
		clear(q.mem[len(kept):])
		q.mem = kept
		if lost > 0 {
			q.lose(lost, errNoRoom)
			lost = 0
		}
	}
}

// spillMemory moves all waiting verdicts to the spill file and reports whether
// memory is empty now. The caller holds mu.
func (q *Queue) spillMemory() bool {
	if q.spill == nil {
		return false
	}
	if len(q.mem) == 0 {
		return true
	}
	lines := make([][]byte, len(q.mem))
	for i, it := range q.mem {
		lines[i] = it.data
	}
	if err := q.spill.append(lines); err != nil {
		q.note(fmt.Errorf("%s: spill: %w", q.stats.Name, err))
		return false
	}
	q.stats.Spilled += uint64(len(lines))
	q.mem, q.memBytes = nil, 0
	return true
}

// Stats returns the counters.
func (q *Queue) Stats() QueueStats {
	q.mu.Lock()
	defer q.mu.Unlock()
	s := q.stats
	s.Pending = q.waiting() + q.inFlight
	return s
}

// waiting counts verdicts in memory and on disk. The caller holds mu.
func (q *Queue) waiting() int {
	n := len(q.mem)
	if q.spill != nil {
		n += q.spill.lines
	}
	return n
}

// Close stops the queue. It tries to deliver what is left until ctx ends, and
// writes the rest to the spill file. The error says how many verdicts were
// lost, if any. Close also closes the sink if it can be closed.
func (q *Queue) Close(ctx context.Context) error {
	q.mu.Lock()
	first := !q.closed
	q.closed = true
	q.mu.Unlock()
	if first {
		close(q.stop)
	}
	defer q.report()
	defer q.cancel()
	select {
	case <-q.done:
	case <-ctx.Done():
		q.cancel()
		grace := time.NewTimer(closeGrace)
		defer grace.Stop()
		select {
		case <-q.done:
		case <-grace.C:
			return fmt.Errorf("%s: the sink does not stop: %w", q.stats.Name, ctx.Err())
		}
	}
	if !first {
		return nil
	}
	return errors.Join(q.finish(), q.closeSink())
}

func (q *Queue) closeSink() error {
	if c, ok := q.sink.(io.Closer); ok {
		return c.Close()
	}
	return nil
}

// finish saves what was not delivered.
func (q *Queue) finish() error {
	q.mu.Lock()
	defer q.mu.Unlock()
	if !q.spillMemory() && len(q.mem) > 0 {
		n := len(q.mem)
		q.mem, q.memBytes = nil, 0
		err := errors.New("closed before they could be delivered")
		q.lose(n, err)
		return fmt.Errorf("%s: %d verdicts lost: %w", q.stats.Name, n, err)
	}
	if q.spill != nil {
		// Otherwise the next run would send delivered verdicts again.
		if err := q.spill.compact(); err != nil {
			return fmt.Errorf("%s: spill: %w", q.stats.Name, err)
		}
	}
	return nil
}

// run is the only goroutine that sends. It ends when the queue is closed and
// empty, or when an attempt fails that began after Close. Close then saves what
// is left.
func (q *Queue) run() {
	defer close(q.done)
	failures := 0
	for q.waitForWork(failures > 0) {
		closing := q.isClosing()
		b := q.take()
		if len(b.items) == 0 {
			// Only unreadable lines, or the disk failed.
			q.settle(b, nil)
			q.report()
			if b.err != nil && !closing {
				q.pause(q.o.RetryMin, false)
			}
			if b.err != nil && closing {
				return
			}
			continue
		}
		err := q.send(b)
		left, outage := q.settle(b, err)
		q.report()
		if left == 0 {
			failures = 0
			continue
		}
		if closing {
			return
		}
		if left < len(b.items) {
			failures = 0 // the receiver took something
		}
		failures++
		q.pause(max(jittered(q.o.RetryMin, q.o.RetryMax, failures), retryAfter(err)), outage)
		if q.isClosing() && q.spill != nil {
			// The receiver was down a moment ago and everything is safe on disk:
			// no reason to delay the shutdown.
			return
		}
	}
}

func (q *Queue) isClosing() bool {
	select {
	case <-q.stop:
		return true
	default:
		return false
	}
}

// waitForWork blocks until there is something to send. The first verdict waits
// a moment for others, so that they share a request, but not again after a
// failure. It returns false when the queue is closed and empty.
func (q *Queue) waitForWork(retry bool) bool {
	var flush <-chan time.Time
	for {
		q.mu.Lock()
		memory, total := len(q.mem), q.waiting()
		q.mu.Unlock()
		if q.isClosing() {
			return total > 0
		}
		if memory >= q.o.BatchSize || total > memory || retry && total > 0 {
			return true
		}
		if total > 0 && flush == nil {
			flush = time.After(q.o.FlushInterval)
		}
		select {
		case <-q.wake:
		case <-q.stop:
		case <-flush:
			return true
		}
	}
}

// pause waits for d or for Close. With save, the waiting verdicts go to disk
// now, and so do those that arrive during the pause: an outage can outlast the
// sensor.
func (q *Queue) pause(d time.Duration, save bool) {
	end := time.NewTimer(d)
	defer end.Stop()
	store := func() {
		q.mu.Lock()
		q.spillMemory()
		q.mu.Unlock()
		q.report()
	}
	if save {
		store()
	}
	var flush <-chan time.Time
	for {
		select {
		case <-end.C:
			return
		case <-q.stop:
			return
		case <-q.wake:
			if save && flush == nil {
				flush = time.After(q.o.FlushInterval)
			}
		case <-flush:
			flush = nil
			store()
		}
	}
}

// batch is what one attempt sends.
type batch struct {
	items    []item
	verdicts []verdict.Verdict
	// The batch covers this many lines and bytes at the start of the spill file.
	// The first fromDisk items come from them; other lines could not be read.
	lines    int
	length   int64
	fromDisk int
	err      error // reading the spill file failed
}

func (b *batch) add(it item) bool {
	var v verdict.Verdict
	if json.Unmarshal(it.data, &v) != nil {
		return false
	}
	it.rank = v.Severity.Rank()
	b.items, b.verdicts = append(b.items, it), append(b.verdicts, v)
	return true
}

// take collects the next batch, the oldest verdicts first. Lines stay in the
// spill file until settle.
func (q *Queue) take() (b batch) {
	q.mu.Lock()
	defer q.mu.Unlock()
	size := 0
	if q.spill != nil && q.spill.lines > 0 {
		lines, length, err := q.spill.peek(q.o.BatchSize, maxQueued, maxBatchBytes)
		if err != nil {
			q.diskFailed(err)
			b.err = err
			return b
		}
		b.lines, b.length = len(lines), length
		for _, l := range lines {
			if b.add(item{data: l}) {
				b.fromDisk++
				size += len(l)
			}
		}
		if q.spill.lines > b.lines {
			return b // what is in memory is newer
		}
	}
	n := 0
	for n < len(q.mem) && len(b.items) < q.o.BatchSize && size < maxBatchBytes {
		it := q.mem[n]
		n++
		size += len(it.data)
		q.memBytes -= len(it.data)
		if !b.add(it) {
			q.lose(1, errors.New("cannot be decoded"))
		}
	}
	q.mem = slices.Delete(q.mem, 0, n)
	q.inFlight = len(b.items) - b.fromDisk
	return b
}

// diskFailed handles a spill file that cannot be read. If it was removed or cut
// off, its verdicts are gone. Other errors may pass. The caller holds mu.
func (q *Queue) diskFailed(err error) {
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		q.lose(q.spill.lines, err)
		if err := q.spill.reset(); err != nil {
			q.note(fmt.Errorf("%s: spill: %w", q.stats.Name, err))
		}
		return
	}
	q.note(fmt.Errorf("%s: spill: %w", q.stats.Name, err))
}

func (q *Queue) send(b batch) error {
	ctx, cancel := context.WithTimeout(q.ctx, q.o.SendTimeout)
	defer cancel()
	return q.sink.Send(ctx, b.verdicts)
}

// settle records the outcome of an attempt. It returns how many verdicts of the
// batch still have to be delivered, and whether the reason is the receiver as a
// whole rather than single verdicts.
func (q *Queue) settle(b batch, err error) (left int, outage bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.inFlight = 0
	if n := b.lines - b.fromDisk; n > 0 {
		q.lose(n, errors.New("unreadable lines in the spill file"))
	}
	if len(b.items) == 0 && b.lines == 0 {
		return 0, false
	}
	var (
		again    []item
		lost     int
		firstErr error
	)
	for i, e := range outcomes(len(b.items), err) {
		it := b.items[i]
		if errors.Is(e, errItem) {
			it.tries++
		}
		switch {
		case e == nil:
			q.stats.Sent++
		case errors.Is(e, ErrRejected) || it.tries >= maxItemTries:
			lost++
			if firstErr == nil {
				firstErr = e
			}
		default:
			again = append(again, it)
			outage = outage || it.tries == 0
		}
	}
	if lost > 0 {
		q.lose(lost, firstErr)
	}
	if len(again) > 0 {
		q.note(fmt.Errorf("%s: %d verdicts wait for another attempt: %w", q.stats.Name, len(again), err))
	}
	if err == nil && b.lines == b.fromDisk {
		q.stats.LastError = ""
	}
	q.putBack(b, again, outage)
	return len(again), outage
}

// putBack returns undelivered verdicts to the front of the list. The caller
// holds mu.
func (q *Queue) putBack(b batch, again []item, outage bool) {
	if b.lines > 0 {
		if outage && len(again) == len(b.items) && b.lines == b.fromDisk {
			again = again[b.fromDisk:] // nothing changed on disk
		} else if err := q.spill.advance(b.lines, b.length); err != nil {
			q.note(fmt.Errorf("%s: spill: %w", q.stats.Name, err))
		}
	}
	if len(again) == 0 {
		return
	}
	for _, it := range again {
		q.memBytes += len(it.data)
	}
	q.mem = append(slices.Clip(again), q.mem...)
	q.enforceLimits()
}

// outcomes spreads the result of Send over the n verdicts of the batch.
func outcomes(n int, err error) []error {
	out := make([]error, n)
	if err == nil {
		return out
	}
	var pe *PartialError
	if !errors.As(err, &pe) {
		for i := range out {
			out[i] = err
		}
		return out
	}
	for _, it := range pe.Items {
		if it.Index < 0 || it.Index >= n {
			continue
		}
		out[it.Index] = it.Err
		if it.Err == nil {
			out[it.Index] = err
		}
	}
	return out
}
