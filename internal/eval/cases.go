// Package eval measures how well a detector separates labelled sessions. It
// knows nothing about how the detector works: it hands over events, collects
// verdicts and counts.
package eval

import (
	"strconv"
	"time"

	"github.com/theHabesa1/syscadence/internal/event"
	"github.com/theHabesa1/syscadence/internal/simulate"
)

// Case is one labelled session.
type Case struct {
	Name     string
	Label    simulate.Label
	HostRole string // simulate.RoleServer, RoleWorkstation or RoleCI
	// Heldout marks cases that are not to be looked at while a detector is
	// tuned.
	Heldout bool
	Events  []event.Event
}

// Seeds of the two synthetic sets. A scenario gives a different session for
// each seed, but all of them come from the same scenario code and the same
// pools of commands.
var (
	defaultSeeds = []uint64{1, 2}
	heldOutSeeds = []uint64{9001, 9002}
)

// DefaultCases returns the synthetic cases that a detector may be tuned with.
func DefaultCases() []Case { return synthetic(defaultSeeds, false) }

// HeldOutCases returns the same scenarios with other seeds. They show whether
// a result is stable, not whether it holds for behaviour that no scenario has.
func HeldOutCases() []Case { return synthetic(heldOutSeeds, true) }

func synthetic(seeds []uint64, heldOut bool) []Case {
	// Any fixed time will do; sessions of different seeds start at different
	// hours of the day.
	day := time.Date(2026, time.June, 1, 0, 0, 0, 0, time.UTC)
	var cases []Case
	for _, s := range simulate.Scenarios() {
		for _, seed := range seeds {
			start := day.Add(time.Duration(seed*7%24) * time.Hour)
			cases = append(cases, Case{
				Name:     s.Name + "/" + strconv.FormatUint(seed, 10),
				Label:    s.Label,
				HostRole: s.HostRole,
				Heldout:  heldOut,
				Events:   s.Generate(simulate.Rand(seed), start),
			})
		}
	}
	return cases
}
