// Package engine turns host events into verdicts. It follows every process to
// the session it was born in, measures how that session behaves, and scores it
// on two axes: is an agent driving, and is the work offensive.
package engine

import (
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/theHabesa1/syscadence/internal/score"
)

// Config tunes the engine. The zero value is not usable; start from
// DefaultConfig.
type Config struct {
	// Window is how far back a session is judged.
	Window time.Duration `yaml:"window" json:"window"`
	// HostRole is server, workstation, ci or empty (unknown). On servers agent
	// activity alone is worth an alert.
	HostRole string       `yaml:"host_role" json:"host_role"`
	Policy   score.Policy `yaml:"policy" json:"policy"`
	// ReportAgentActivity emits ai-agent-active verdicts.
	ReportAgentActivity bool `yaml:"report_agent_activity" json:"report_agent_activity"`
	// UpdateInterval is the shortest time between two revisions of a verdict
	// whose severity did not change.
	UpdateInterval time.Duration `yaml:"update_interval" json:"update_interval"`
	Ignore         []IgnoreRule  `yaml:"ignore" json:"ignore"`

	// Indicator looks up a remote address or name in imported threat feeds. It
	// may be nil. A hit names the framework and supports a verdict; on its own it
	// raises none, because addresses are reassigned.
	Indicator func(ip, domain string, at time.Time) (name, confidence string, ok bool) `yaml:"-" json:"-"`

	MaxProcesses int `yaml:"max_processes" json:"max_processes"` // per host
	MaxSessions  int `yaml:"max_sessions" json:"max_sessions"`   // over all hosts
	MaxHosts     int `yaml:"max_hosts" json:"max_hosts"`
}

// IgnoreRule suppresses verdicts for known activity, such as an authorised
// test. All given fields must match, and at least one must be given. There is
// deliberately no way to ignore a tool by name everywhere.
type IgnoreRule struct {
	Reason string `yaml:"reason" json:"reason"`
	Host   string `yaml:"host" json:"host"`   // exact host name
	User   string `yaml:"user" json:"user"`   // exact user name of the session root
	Root   string `yaml:"root" json:"root"`   // RE2 on the root command line
	Image  string `yaml:"image" json:"image"` // RE2 on the container image
	// Until ends the exception. Permanent exceptions are allowed but should be
	// rare.
	Until time.Time `yaml:"until" json:"until"`

	root, image *regexp.Regexp
}

// DefaultConfig returns the shipped settings.
func DefaultConfig() Config {
	return Config{
		Window:              45 * time.Minute,
		Policy:              score.DefaultPolicy(),
		ReportAgentActivity: true,
		UpdateInterval:      5 * time.Minute,
		MaxProcesses:        200_000,
		MaxSessions:         20_000,
		MaxHosts:            5_000,
	}
}

func (c *Config) prepare() error {
	if c.Window < time.Minute || c.Window > 24*time.Hour {
		return errors.New("engine: window must be between 1m and 24h")
	}
	switch c.HostRole {
	case "", "server", "workstation", "ci":
	default:
		return fmt.Errorf("engine: unknown host_role %q", c.HostRole)
	}
	if c.MaxProcesses < 100 || c.MaxSessions < 10 || c.MaxHosts < 1 {
		return errors.New("engine: max_processes, max_sessions or max_hosts is too small")
	}
	p := c.Policy
	if p.AgentThreshold <= 0 || p.AgentThreshold > 1 || p.OffensiveThreshold <= 0 || p.OffensiveThreshold > 1 ||
		p.MinAgentSignals < 1 || p.MinOffensiveSignals < 1 {
		return errors.New("engine: policy thresholds must be in (0, 1] and minimum signal counts at least 1")
	}
	ignore := make([]IgnoreRule, len(c.Ignore))
	copy(ignore, c.Ignore)
	for i := range ignore {
		r := &ignore[i]
		if r.Reason == "" {
			return fmt.Errorf("engine: ignore rule %d needs a reason", i+1)
		}
		if r.Host == "" && r.User == "" && r.Root == "" && r.Image == "" {
			return fmt.Errorf("engine: ignore rule %q matches everything", r.Reason)
		}
		var err error
		if r.Root != "" {
			if r.root, err = regexp.Compile(r.Root); err != nil {
				return fmt.Errorf("engine: ignore rule %q: %w", r.Reason, err)
			}
		}
		if r.Image != "" {
			if r.image, err = regexp.Compile(r.Image); err != nil {
				return fmt.Errorf("engine: ignore rule %q: %w", r.Reason, err)
			}
		}
	}
	c.Ignore = ignore
	return nil
}
