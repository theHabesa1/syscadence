// Package rules compiles one detection source into the native language of each
// SIEM: Rapid7 LEQL, Microsoft Sentinel KQL, Google SecOps YARA-L, Google Cloud
// alert policies and Sigma.
//
// A rule is a small typed expression over canonical field names. Backends map
// the names and render the expression. A backend that cannot express a rule
// must say so with ErrUnsupported; it must never emit a weaker rule silently.
package rules

import (
	"errors"
	"time"
)

// Source is the log a rule reads.
type Source string

const (
	SourceVerdict Source = "verdict"   // our own engine's output
	SourceProcess Source = "process"   // process starts from any EDR or agent
	SourceAWS     Source = "cloud_aws" // CloudTrail
	SourceGCP     Source = "cloud_gcp" // Cloud Audit Logs
	SourceWeb     Source = "web"       // web server access logs
	SourceDNS     Source = "dns"
)

// Fields lists the canonical field names per source. Rules may use no others.
var Fields = map[Source][]string{
	SourceVerdict: {"verdict.class", "verdict.severity", "verdict.score", "verdict.agent_score", "verdict.offensive_score", "verdict.framework", "verdict.host_role", "verdict.session_id", "host.name"},
	SourceProcess: {"process.name", "process.command_line", "process.path", "process.user", "parent.name", "parent.command_line", "parent.path", "host.name", "host.os"},
	SourceAWS:     {"cloud.action", "cloud.service", "cloud.error_code", "cloud.user_agent", "cloud.source_ip", "cloud.principal", "cloud.credential", "cloud.account", "cloud.region"},
	SourceGCP:     {"cloud.action", "cloud.service", "cloud.error_code", "cloud.user_agent", "cloud.source_ip", "cloud.principal", "cloud.credential", "cloud.account"},
	SourceWeb:     {"http.method", "http.path", "http.status", "http.user_agent", "http.referer", "source.ip", "host.name"},
	SourceDNS:     {"dns.query", "source.ip", "host.name"},
}

// Rule is one detection.
type Rule struct {
	ID             string     `yaml:"id"` // UUID, never reused
	Name           string     `yaml:"name"`
	Status         string     `yaml:"status"` // experimental, test, stable
	Description    string     `yaml:"description"`
	Severity       string     `yaml:"severity"` // low, medium, high, critical
	Attack         []string   `yaml:"attack"`   // technique ids
	Tactics        []string   `yaml:"tactics"`  // ATT&CK tactic names without spaces, e.g. CredentialAccess
	Source         Source     `yaml:"source"`
	Match          Expr       `yaml:"match"`
	Threshold      *Threshold `yaml:"threshold,omitempty"`
	FalsePositives []string   `yaml:"false_positives"`
	References     []string   `yaml:"references"`
	// Native replaces the compiled query for one backend when the expression
	// language is not enough (cadence in KQL, for example). Keys are backend
	// names. A rule with only native queries has an empty Match.
	Native map[string]string `yaml:"native,omitempty"`
	// Exclude lists backends that must not receive this rule, with a reason.
	Exclude map[string]string `yaml:"exclude,omitempty"`
	Tests   []Test            `yaml:"tests"`

	Path string `yaml:"-"` // file the rule came from
}

// Expr is a boolean tree. Exactly one of All, Any, Not or Field is set.
type Expr struct {
	All   []Expr `yaml:"all,omitempty"`
	Any   []Expr `yaml:"any,omitempty"`
	Not   *Expr  `yaml:"not,omitempty"`
	Field string `yaml:"field,omitempty"`
	Op    Op     `yaml:"op,omitempty"`
	// Value holds the operand for single-value operators, Values for "in",
	// "contains_any" and "cidr". Catalog names a list in catalog.yaml, such as
	// "tools.discovery", "tools.*", "shells" or "llm_domains", and is expanded
	// into Values when the rule is loaded.
	Value   string   `yaml:"value,omitempty"`
	Values  []string `yaml:"values,omitempty"`
	Catalog string   `yaml:"catalog,omitempty"`
}

// Op is a comparison. All text comparisons ignore case.
type Op string

const (
	OpEq          Op = "eq"
	OpIn          Op = "in"
	OpContains    Op = "contains"
	OpContainsAny Op = "contains_any"
	OpStartsWith  Op = "startswith"
	OpEndsWith    Op = "endswith"
	OpRegex       Op = "regex" // RE2, unanchored, ignores case
	OpGTE         Op = "gte"   // numeric
	OpLTE         Op = "lte"   // numeric
	OpCIDR        Op = "cidr"
	OpExists      Op = "exists"
)

// IsZero reports whether the expression is empty.
func (e Expr) IsZero() bool {
	return len(e.All) == 0 && len(e.Any) == 0 && e.Not == nil && e.Field == ""
}

// Threshold turns a rule into a windowed count per group.
type Threshold struct {
	GroupBy []string `yaml:"group_by"`
	// Distinct counts different values of one field instead of events.
	Distinct string        `yaml:"distinct,omitempty"`
	Count    int           `yaml:"count"`
	Window   time.Duration `yaml:"window"`
}

// Test is an executable example. Each event maps canonical fields to values.
type Test struct {
	Name   string              `yaml:"name"`
	Events []map[string]string `yaml:"events"`
	Match  bool                `yaml:"match"`
}

// ErrUnsupported is wrapped by backends for rules they cannot express.
var ErrUnsupported = errors.New("rule cannot be expressed for this target")

// Artifact is one generated file.
type Artifact struct {
	Path    string // relative to the backend's output directory
	Content []byte
}

// Backend renders rules for one SIEM.
type Backend interface {
	// Name is the key used in Rule.Native, Rule.Exclude and the CLI.
	Name() string
	// Query renders the query text of one rule.
	Query(r *Rule) (string, error)
	// Bundle renders the deployable files for all rules it is given. Rules for
	// which Query returns ErrUnsupported are not passed in.
	Bundle(rs []*Rule) ([]Artifact, error)
}
