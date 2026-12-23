package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync/atomic"
	"time"

	"github.com/theHabesa1/syscadence/internal/config"
	"github.com/theHabesa1/syscadence/internal/event"
	"github.com/theHabesa1/syscadence/internal/feeds"
	"github.com/theHabesa1/syscadence/internal/sensor"
	"github.com/theHabesa1/syscadence/internal/sink"
	"github.com/theHabesa1/syscadence/internal/verdict"
)

// delivery hands verdicts to every configured sink. Each has its own queue, so
// one SIEM that is down does not hold up the others.
type delivery struct {
	names  []string
	queues []*sink.Queue
}

func newDelivery(c config.Config) (*delivery, error) {
	d := &delivery{}
	for i, sc := range c.Sinks {
		s, err := sink.FromConfig(sc)
		if err != nil {
			return nil, errors.Join(fmt.Errorf("sinks[%d]: %w", i, err), d.close())
		}
		d.names = append(d.names, s.Name())
		d.queues = append(d.queues, sink.NewQueue(s, sc.QueueOptions()))
	}
	return d, nil
}

func (d *delivery) send(vs []verdict.Verdict) {
	if len(vs) == 0 {
		return
	}
	for _, q := range d.queues {
		q.Add(vs)
	}
}

func (d *delivery) stats() map[string]sink.QueueStats {
	m := map[string]sink.QueueStats{}
	for i, q := range d.queues {
		name := d.names[i]
		if _, dup := m[name]; dup {
			name = fmt.Sprintf("%s-%d", name, i+1)
		}
		m[name] = q.Stats()
	}
	return m
}

// close flushes the queues. What cannot be delivered in time is written to the
// spill file, if one is configured.
func (d *delivery) close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var errs []error
	for i, q := range d.queues {
		if err := q.Close(ctx); err != nil {
			errs = append(errs, fmt.Errorf("sink %s: %w", d.names[i], err))
		}
	}
	return errors.Join(errs...)
}

// sensorStats carries counters from the kernel sensor to the status record.
type sensorStats struct{ dropped atomic.Uint64 }

func runSensor(ctx context.Context, s config.Source, emit func(event.Event), st *sensorStats, errOut io.Writer) error {
	return sensor.Run(ctx, sensor.Options{
		Logf:          func(format string, a ...any) { fmt.Fprintf(errOut, "syscadence: sensor: "+format+"\n", a...) },
		NoModelLookup: s.NoModelLookup,
		OnStats:       func(s sensor.Stats) { st.dropped.Store(s.Dropped) },
	}, emit)
}

// indicatorLookup adapts the imported indicator list to the engine.
func indicatorLookup(set *feeds.Set) func(ip, domain string, at time.Time) (string, string, bool) {
	return func(ip, domain string, at time.Time) (string, string, bool) {
		if ip != "" {
			if i, ok := set.MatchIP(ip, at); ok && i.Framework != "" {
				return i.Framework, i.Confidence, true
			}
		}
		if domain != "" {
			if i, ok := set.MatchDomain(domain, at); ok && i.Framework != "" {
				return i.Framework, i.Confidence, true
			}
		}
		return "", "", false
	}
}
