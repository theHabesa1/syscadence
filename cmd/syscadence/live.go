package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/theHabesa1/syscadence/internal/config"
	"github.com/theHabesa1/syscadence/internal/event"
	"github.com/theHabesa1/syscadence/internal/source"
)

// live runs until ctx ends or every source is finished. One goroutine owns the
// engines; sources feed it through a bounded channel, so a slow consumer slows
// file readers down instead of using up memory.
func live(ctx context.Context, c config.Config, errOut io.Writer) error {
	p, err := newPipeline(c)
	if err != nil {
		return err
	}
	dst, err := newDelivery(c)
	if err != nil {
		return err
	}
	srcCtx, stopSources := context.WithCancel(ctx)
	defer stopSources()

	events := make(chan event.Event, eventBuffer)
	emit := func(ev event.Event) {
		select {
		case events <- ev:
		case <-srcCtx.Done():
		}
	}
	type result struct {
		name string
		err  error
	}
	done := make(chan result, len(c.Sources))
	stats := &sensorStats{}
	var decodeErrors []*errorLog
	for _, s := range c.Sources {
		s := s
		name := s.Type
		if s.Type == "ebpf" {
			go func() { done <- result{name, runSensor(srcCtx, s, emit, stats, errOut)} }()
			continue
		}
		d, err := decoder(s.Type)
		if err != nil {
			return err
		}
		log := newErrorLog(errOut, name)
		decodeErrors = append(decodeErrors, log)
		go func() {
			r := io.Reader(os.Stdin)
			if s.File != "-" {
				f := source.Follow(srcCtx, s.File, s.FromStart)
				defer f.Close()
				r = f
			}
			done <- result{name, source.Read(srcCtx, r, d, emit, log.line)}
		}()
	}

	tick := time.NewTicker(idleTick)
	defer tick.Stop()
	var statusC <-chan time.Time
	if c.Status.Interval > 0 {
		t := time.NewTicker(c.Status.Interval)
		defer t.Stop()
		statusC = t.C
	}
	status := func() {
		rec := map[string]any{"time": time.Now().UTC(), "event_kind": "status", "vendor": "syscadence", "version": p.Version,
			"engine": p.Host.Stats(), "queue": len(events), "delivery": dst.stats()}
		if n := stats.dropped.Load(); n > 0 {
			rec["events_dropped_in_kernel"] = n
		}
		bad := 0
		for _, l := range decodeErrors {
			bad += l.count()
		}
		rec["lines_not_understood"] = bad
		line, _ := json.Marshal(rec)
		fmt.Fprintln(errOut, string(line))
	}

	lastEvent := time.Now()
	running := len(c.Sources)
	var failed error
	for running > 0 {
		select {
		case ev := <-events:
			lastEvent = time.Now()
			dst.send(p.Process(ev))
		case <-tick.C:
			// Event time stands still while nothing happens; sessions must
			// still be scored.
			dst.send(p.Idle(time.Since(lastEvent)))
		case <-statusC:
			status()
		case r := <-done:
			running--
			if r.err != nil && !errors.Is(r.err, context.Canceled) {
				failed = errors.Join(failed, fmt.Errorf("source %s: %w", r.name, r.err))
				// A sensor that stops must not go unnoticed: stop, and let the
				// service manager restart everything.
				stopSources()
			}
		}
	}
	for { // sources have ended; take what they left
		select {
		case ev := <-events:
			dst.send(p.Process(ev))
			continue
		default:
		}
		break
	}
	dst.send(p.Finish())
	status()
	return errors.Join(failed, dst.close())
}
