// Package pipeline joins the engines: host events go to one, cloud events to the
// other, and time moves on for both.
package pipeline

import (
	"time"

	"github.com/theHabesa1/syscadence/internal/engine"
	"github.com/theHabesa1/syscadence/internal/event"
	"github.com/theHabesa1/syscadence/internal/verdict"
)

// CloudEngine is the part of the cloud engine the pipeline needs.
type CloudEngine interface {
	Process(event.Event) []verdict.Verdict
}

// Pipeline routes events. It is not safe for concurrent use.
type Pipeline struct {
	Host    *engine.Engine
	Cloud   CloudEngine
	Version string

	clock  time.Time // latest event time
	ticked time.Time
}

// tickEvery is how much event time may pass before idle sessions are scored.
const tickEvery = 15 * time.Second

// Process handles one event and returns new verdicts.
func (p *Pipeline) Process(ev event.Event) []verdict.Verdict {
	var out []verdict.Verdict
	if ev.Kind == event.KindCloudAPI {
		if p.Cloud != nil {
			out = p.Cloud.Process(ev)
		}
		return p.stamp(out)
	}
	if ev.Time.After(p.clock) {
		p.clock = ev.Time
	}
	if p.ticked.IsZero() {
		p.ticked = p.clock
	}
	if p.clock.Sub(p.ticked) >= tickEvery {
		// Score idle sessions as of just before this event.
		out = append(out, p.Host.Tick(p.clock)...)
		p.ticked = p.clock
	}
	return p.stamp(append(out, p.Host.Process(ev)...))
}

// Tick scores sessions that have gone quiet by now.
func (p *Pipeline) Tick(now time.Time) []verdict.Verdict {
	if now.Before(p.clock) {
		now = p.clock
	}
	p.ticked = now
	return p.stamp(p.Host.Tick(now))
}

// Idle scores quiet sessions when no event has arrived for d. It moves on from
// the last event rather than from the wall clock, so that reading an old log
// does not age its evidence.
func (p *Pipeline) Idle(d time.Duration) []verdict.Verdict {
	if p.clock.IsZero() {
		return nil
	}
	return p.Tick(p.clock.Add(d))
}

// Finish reports what is still pending at the end of a recording.
func (p *Pipeline) Finish() []verdict.Verdict {
	if p.clock.IsZero() {
		return nil
	}
	return p.Tick(p.clock.Add(10 * time.Minute))
}

func (p *Pipeline) stamp(vs []verdict.Verdict) []verdict.Verdict {
	for i := range vs {
		vs[i].Version = p.Version
	}
	return vs
}
