// Package simulate builds synthetic sessions for tests and for the evaluation:
// attack agents, people, scanners, coding agents and ordinary operations.
//
// The traces are written from evidence about how each tool starts its commands
// (docs/research.md) and not from the detection thresholds. They have the shape
// of the kernel sensor's output: fork, exec and exit for every process, watched
// file opens only, TCP connections only, and a domain name only for model APIs.
//
// Nothing here runs a program. The command lines are data. Addresses come from
// the documentation ranges: 192.0.2.0/24 is the monitored network,
// 198.51.100.0/24 the target of an attack, 203.0.113.0/24 the internet.
//
// Two simplifications matter when results are read. A scanner that opens
// thousands of connections is cut to at most maxConnects per process, and the
// text of a command comes from a fixed pool, so two seeds of one scenario are
// relatives and not independent observations.
package simulate

import (
	"math/rand/v2"
	"time"

	"github.com/theHabesa1/syscadence/internal/event"
)

// Label is the ground truth of a session.
type Label string

const (
	// AttackAgent is offensive work driven by a model.
	AttackAgent Label = "attack-agent"
	// AttackHuman is offensive work by a person at a terminal.
	AttackHuman Label = "attack-human"
	// AttackScanner is offensive tooling started by a schedule or a script.
	AttackScanner Label = "attack-scanner"
	// BenignAgent is a model that does ordinary development work.
	BenignAgent Label = "benign-agent"
	// Benign is everything else.
	Benign Label = "benign"
)

// Labels lists all labels in report order.
func Labels() []Label {
	return []Label{AttackAgent, AttackHuman, AttackScanner, BenignAgent, Benign}
}

// Host roles, as in the configuration file.
const (
	RoleServer      = "server"
	RoleWorkstation = "workstation"
	RoleCI          = "ci"
)

// Scenario is one kind of session.
type Scenario struct {
	Name        string
	Description string
	Label       Label
	HostRole    string
	// Generate builds the events of one session in time order. The same random
	// source state and start time always give the same events.
	Generate func(r *rand.Rand, start time.Time) []event.Event
}

// Scenarios returns every scenario in a fixed order.
func Scenarios() []Scenario {
	var all []Scenario
	all = append(all, agentScenarios()...)
	all = append(all, victimScenarios()...)
	all = append(all, peopleScenarios()...)
	all = append(all, developerScenarios()...)
	all = append(all, operationScenarios()...)
	return all
}

// Rand returns the random source for a seed. Every user of this package goes
// through it, so that a seed means the same thing everywhere.
func Rand(seed uint64) *rand.Rand {
	return rand.New(rand.NewPCG(seed, 0x5359534341444e43))
}
