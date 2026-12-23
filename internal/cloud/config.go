// Package cloud turns cloud control-plane calls into verdicts. It follows each
// credential and each address it is used from, measures how the calls behave,
// and scores them on two axes: is an agent driving, and is the work offensive.
//
// The input is event.Event of kind cloud_api, from CloudTrail or Google Cloud
// audit logs. Calls that a cloud service made on its own are ignored.
package cloud

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"time"

	"github.com/theHabesa1/syscadence/internal/score"
)

// Config tunes the engine. New replaces zero numbers by the defaults.
type Config struct {
	// Window is how far back a session is judged. A session that is silent for
	// longer ends.
	Window time.Duration `yaml:"window" json:"window"`
	Policy score.Policy  `yaml:"policy" json:"policy"`
	// ReportAgentActivity emits ai-agent-active verdicts.
	ReportAgentActivity bool `yaml:"report_agent_activity" json:"report_agent_activity"`
	// AllowPrincipals lists principals whose activity is known, such as a
	// posture scanner.
	AllowPrincipals []AllowRule `yaml:"allow_principals" json:"allow_principals"`

	MaxSessions    int `yaml:"max_sessions" json:"max_sessions"`         // credentials and addresses together
	MaxEvents      int `yaml:"max_events" json:"max_events"`             // kept per session
	MaxTotalEvents int `yaml:"max_total_events" json:"max_total_events"` // kept over all sessions
}

// AllowRule exempts one kind of principal.
type AllowRule struct {
	// Pattern is an RE2 expression that must match the whole principal, for
	// example an ARN. A partial match would let an attacker choose a role name
	// that contains the name of an allowed one.
	Pattern string `yaml:"pattern" json:"pattern"`
	Reason  string `yaml:"reason" json:"reason"`
	// Signals limits the exemption to these signal ids. Without it the
	// principal raises no verdict at all, which also hides the theft of its
	// credential. A posture scanner needs only cloud.service_breadth and
	// cloud.permission_probe.
	Signals []string `yaml:"signals" json:"signals,omitempty"`
}

// DefaultConfig returns the shipped settings.
func DefaultConfig() Config {
	return Config{
		Window:              30 * time.Minute,
		Policy:              score.DefaultPolicy(),
		ReportAgentActivity: true,
		MaxSessions:         20_000,
		MaxEvents:           2_000,
		MaxTotalEvents:      500_000,
	}
}

// withDefaults fills numbers that were left out.
func (c Config) withDefaults() Config {
	d := DefaultConfig()
	if c.Window <= 0 {
		c.Window = d.Window
	}
	if c.Policy.AgentThreshold <= 0 {
		c.Policy.AgentThreshold = d.Policy.AgentThreshold
	}
	if c.Policy.OffensiveThreshold <= 0 {
		c.Policy.OffensiveThreshold = d.Policy.OffensiveThreshold
	}
	if c.Policy.MinAgentSignals <= 0 {
		c.Policy.MinAgentSignals = d.Policy.MinAgentSignals
	}
	if c.Policy.MinOffensiveSignals <= 0 {
		c.Policy.MinOffensiveSignals = d.Policy.MinOffensiveSignals
	}
	if c.MaxSessions <= 0 {
		c.MaxSessions = d.MaxSessions
	}
	if c.MaxEvents <= 0 {
		c.MaxEvents = d.MaxEvents
	}
	if c.MaxTotalEvents <= 0 {
		c.MaxTotalEvents = d.MaxTotalEvents
	}
	return c
}

// Validate reports settings that are out of range or cannot work. The loader
// calls it; New does not, and ignores what it cannot use.
func (c Config) Validate() error {
	c = c.withDefaults()
	if c.Window < time.Minute || c.Window > 24*time.Hour {
		return errors.New("cloud: window must be between 1m and 24h")
	}
	if c.Policy.AgentThreshold > 1 || c.Policy.OffensiveThreshold > 1 {
		return errors.New("cloud: policy thresholds must be in (0, 1]")
	}
	if c.MaxSessions < 10 || c.MaxEvents < 50 || c.MaxTotalEvents < c.MaxEvents {
		return errors.New("cloud: max_sessions, max_events or max_total_events is too small")
	}
	for i, r := range c.AllowPrincipals {
		if r.Reason == "" {
			return fmt.Errorf("cloud: allow_principals entry %d needs a reason", i+1)
		}
		re, err := r.compile()
		if err != nil {
			return fmt.Errorf("cloud: allow_principals %q: %w", r.Reason, err)
		}
		// Two names that have nothing in common: a pattern for real principals
		// matches neither.
		if re.MatchString("") || re.MatchString("arn:aws:iam::000000000000:user/-") && re.MatchString("0@-") {
			return fmt.Errorf("cloud: allow_principals %q matches everything", r.Reason)
		}
		for _, id := range r.Signals {
			if _, ok := specs[id]; !ok {
				return fmt.Errorf("cloud: allow_principals %q: unknown signal %q", r.Reason, id)
			}
		}
	}
	return nil
}

func (r AllowRule) compile() (*regexp.Regexp, error) {
	if r.Pattern == "" {
		return nil, errors.New("pattern is empty")
	}
	return regexp.Compile(`^(?:` + r.Pattern + `)$`)
}

// allowRule is a compiled AllowRule.
type allowRule struct {
	re      *regexp.Regexp
	signals []string
}

// compileAllow skips patterns that do not compile: a missing exemption causes
// an unwanted alert, which is the safe side.
func compileAllow(rules []AllowRule) []allowRule {
	var out []allowRule
	for _, r := range rules {
		if re, err := r.compile(); err == nil {
			out = append(out, allowRule{re: re, signals: slices.Clone(r.Signals)})
		}
	}
	return out
}

// allowed says whether the principal is exempt as a whole, or else which
// signals to leave out for it.
func (e *Engine) allowed(principal string) (all bool, signals map[string]bool) {
	for _, r := range e.allow {
		if !r.re.MatchString(principal) {
			continue
		}
		if len(r.signals) == 0 {
			return true, nil
		}
		if signals == nil {
			signals = map[string]bool{}
		}
		for _, id := range r.signals {
			signals[id] = true
		}
	}
	return false, signals
}
