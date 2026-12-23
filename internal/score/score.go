// Package score turns signals into a decision on two independent axes.
//
// Coding assistants and attack agents drive a shell in the same way, so "an LLM
// is typing" cannot be an alert on its own. Scanners and human testers run the
// same tools as attack agents, so "offensive tools ran" does not say who is
// driving. Syscadence keeps the two questions apart and raises its main verdict
// only when both have an answer.
package score

import (
	"math"

	"github.com/theHabesa1/syscadence/internal/verdict"
)

// Policy holds the decision thresholds. All values are fractions from 0 to 1.
type Policy struct {
	AgentThreshold     float64 `yaml:"agent_threshold" json:"agent_threshold"`
	OffensiveThreshold float64 `yaml:"offensive_threshold" json:"offensive_threshold"`
	// MinOffensiveSignals is how many independent offensive observations a
	// verdict needs. One tool name must never be enough.
	MinOffensiveSignals int `yaml:"min_offensive_signals" json:"min_offensive_signals"`
	// MinAgentSignals is the same for the agent axis.
	MinAgentSignals int `yaml:"min_agent_signals" json:"min_agent_signals"`
}

// DefaultPolicy returns the shipped thresholds.
func DefaultPolicy() Policy {
	return Policy{AgentThreshold: 0.55, OffensiveThreshold: 0.55, MinOffensiveSignals: 2, MinAgentSignals: 2}
}

// Decision is the result of scoring one session.
type Decision struct {
	Class     verdict.Class // empty when nothing should be reported
	Severity  verdict.Severity
	Score     float64 // 0 to 1
	Agent     float64 // 0 to 1
	Offensive float64 // 0 to 1
}

// Combine merges signals of one axis with a noisy-OR: every signal closes part
// of the remaining distance to 1. The result never exceeds 1, grows with each
// signal, does not depend on order, and one signal can never contribute more
// than its weight. count is the number of independent observations.
func Combine(signals []verdict.Signal, axis verdict.Axis) (value float64, count int) {
	rest := 1.0
	for _, s := range signals {
		if s.Axis != axis {
			continue
		}
		c := clamp(s.Weight) * clamp(s.Strength)
		if c <= 0 {
			continue
		}
		rest *= 1 - c
		count += max(1, s.Sources)
	}
	return 1 - rest, count
}

// Decide applies the policy. hostRole raises the severity of agent activity on
// servers, where nobody should be running a coding assistant.
func Decide(signals []verdict.Signal, p Policy, hostRole string) Decision {
	agent, nAgent := Combine(signals, verdict.AxisAgent)
	offensive, nOffensive := Combine(signals, verdict.AxisOffensive)
	d := Decision{Agent: agent, Offensive: offensive}

	isAgent := agent >= p.AgentThreshold && nAgent >= p.MinAgentSignals
	isOffensive := offensive >= p.OffensiveThreshold && nOffensive >= p.MinOffensiveSignals

	switch {
	case isAgent && isOffensive:
		d.Class = verdict.AgenticAttack
		// Geometric mean: both axes must be strong for a high score.
		d.Score = math.Sqrt(agent * offensive)
		d.Severity = verdict.High
		if d.Score >= 0.85 {
			d.Severity = verdict.Critical
		}
	case isOffensive:
		d.Class = verdict.OffensiveActivity
		d.Score = offensive * 0.75
		d.Severity = verdict.Medium
	case isAgent:
		d.Class = verdict.AgentActive
		d.Score = agent * 0.3
		d.Severity = verdict.Informational
		if hostRole == "server" {
			d.Score = agent * 0.6
			d.Severity = verdict.Medium
		}
	}
	return d
}

// Percent converts a fraction to the 0 to 100 scale used in verdicts.
func Percent(f float64) int { return int(math.Round(clamp(f) * 100)) }

// Ramp maps x linearly from 0 at lo to 1 at hi. Signals use it so that a value
// just over a threshold counts for less than an extreme one.
func Ramp(x, lo, hi float64) float64 {
	if hi <= lo {
		if x >= hi {
			return 1
		}
		return 0
	}
	return clamp((x - lo) / (hi - lo))
}

func clamp(f float64) float64 {
	if math.IsNaN(f) || f < 0 {
		return 0
	}
	if f > 1 {
		return 1
	}
	return f
}
