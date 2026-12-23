// Package secops compiles rules to YARA-L 2.0 for Google Security Operations.
package secops

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/theHabesa1/syscadence/internal/rules"
	"github.com/theHabesa1/syscadence/internal/rules/gcp/ruleutil"
)

// Name is the key of this backend in Rule.Native and Rule.Exclude.
const Name = "secops"

// Limits of a match window.
// https://docs.cloud.google.com/chronicle/docs/yara-l/match-syntax
const (
	minWindow = time.Minute
	maxWindow = 48 * time.Hour
)

type backend struct{}

// New returns the Google SecOps backend.
func New() rules.Backend { return backend{} }

func (backend) Name() string { return Name }

// Query renders one complete YARA-L rule.
func (backend) Query(r *rules.Rule) (string, error) {
	native, err := ruleutil.Prepare(r, Name)
	if err != nil {
		return "", err
	}
	if native != "" {
		native = strings.ReplaceAll(native, "\r\n", "\n")
		if !ruleRE.MatchString(native) {
			return "", fmt.Errorf("the native query is not a YARA-L rule: %q is missing", "rule <name> {")
		}
		return native, nil
	}
	s := sources[r.Source]
	events := slices.Clone(s.base)
	for _, part := range ruleutil.TopLevel(r.Match) {
		p, err := ruleutil.Render(part, ruleutil.Syntax{And: " and ", Or: " or ", Not: "not ", Leaf: s.leaf})
		if err != nil {
			return "", err
		}
		events = append(events, p)
	}
	outcome := []string{s.risk(r)}
	var match string
	condition := "$e"
	if th := r.Threshold; th != nil {
		w, err := s.window(th)
		if err != nil {
			return "", err
		}
		events = append(events, w.events...)
		match = w.match
		outcome = append(outcome, w.outcome...)
		condition = w.condition
	}
	for _, o := range s.outcome {
		outcome = append(outcome, "$"+o[0]+" = array_distinct($e."+o[1]+")")
	}

	var b strings.Builder
	fmt.Fprintf(&b, "rule %s {\n", ruleName(r))
	section(&b, "meta", meta(r))
	section(&b, "events", events)
	if match != "" {
		section(&b, "match", []string{match})
	}
	section(&b, "outcome", outcome)
	section(&b, "condition", []string{condition})
	return strings.TrimSuffix(b.String(), "\n") + "}", nil
}

var ruleRE = regexp.MustCompile(`(?m)^\s*rule\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{`)

func ruleName(r *rules.Rule) string { return "syscadence_" + ruleutil.Slug(r.Name) }

func section(b *strings.Builder, name string, lines []string) {
	fmt.Fprintf(b, "  %s:\n    %s\n\n", name, strings.Join(lines, "\n    "))
}

func meta(r *rules.Rule) []string {
	flat := func(s string) string { return quote(strings.Join(strings.Fields(s), " ")) }
	out := []string{
		`author = "Syscadence"`,
		"rule_id = " + quote(r.ID),
		"rule_title = " + flat(r.Name),
		"description = " + flat(r.Description),
		"severity = " + quote(strings.ToUpper(r.Severity)),
		"status = " + quote(r.Status),
		"mitre_attack_technique = " + quote(strings.Join(r.Attack, ", ")),
		"mitre_attack_tactic = " + quote(strings.Join(r.Tactics, ", ")),
	}
	if len(r.FalsePositives) > 0 {
		out = append(out, "false_positives = "+flat(strings.Join(r.FalsePositives, "; ")))
	}
	if len(r.References) > 0 {
		out = append(out, "reference = "+flat(strings.Join(r.References, " ")))
	}
	return out
}

// riskScores follow the ranges Google recommends for alerting rules.
// https://docs.cloud.google.com/chronicle/docs/yara-l/outcome-syntax
var riskScores = map[string]int{"low": 35, "medium": 65, "high": 85, "critical": 95}

// risk uses the score of the engine where there is one.
func (s source) risk(r *rules.Rule) string {
	if r.Source == rules.SourceVerdict {
		return "$risk_score = max($e.security_result.risk_score)"
	}
	if r.Threshold != nil {
		return fmt.Sprintf("$risk_score = max(%d)", riskScores[r.Severity])
	}
	return fmt.Sprintf("$risk_score = %d", riskScores[r.Severity])
}

type window struct {
	events, outcome  []string
	match, condition string
}

// window renders a threshold with a hop window: SecOps lays windows of the
// given length over the time line, each a little later than the one before. An
// event without a value for a group variable is left out by SecOps itself.
func (s source) window(th *rules.Threshold) (window, error) {
	var w window
	if th.Window < minWindow || th.Window > maxWindow || th.Window%time.Minute != 0 {
		return w, ruleutil.Unsupported("a window of %s; YARA-L takes whole minutes from 1 minute to 48 hours", th.Window)
	}
	vars := make([]string, len(th.GroupBy))
	for i, g := range th.GroupBy {
		assign, err := s.placeholder(g)
		if err != nil {
			return w, err
		}
		vars[i] = variable(g)
		w.events = append(w.events, assign)
	}
	w.match = strings.Join(vars, ", ") + " over " + minutes(th.Window)
	w.outcome = []string{"$event_count = count_distinct($e.metadata.id)"}
	if th.Distinct == "" {
		w.condition = fmt.Sprintf("#e >= %d", th.Count)
		return w, nil
	}
	assign, err := s.placeholder(th.Distinct)
	if err != nil {
		return w, err
	}
	// An empty value would count as one more distinct value.
	w.events = append(w.events, assign, variable(th.Distinct)+" != \"\"")
	w.outcome = append(w.outcome, "$distinct_count = count_distinct("+variable(th.Distinct)+")")
	w.condition = fmt.Sprintf("$e and $distinct_count >= %d", th.Count)
	return w, nil
}

// placeholder binds a variable to a field.
func (s source) placeholder(name string) (string, error) {
	f, ok := s.fields[name]
	if !ok {
		return "", ruleutil.Unsupported("there is no UDM field for %s", name)
	}
	switch f.kind {
	case kindMissing:
		return "", ruleutil.Unsupported("%s: %s", name, f.reason)
	case kindPlatform, kindScore, kindInt:
		return "", ruleutil.Unsupported("grouping or counting by %s", name)
	case kindProgram:
		return variable(name) + " = " + programShape.value("$e."+f.path), nil
	case kindURL:
		return variable(name) + " = " + urlShape.value("$e."+f.path), nil
	}
	return variable(name) + " = $e." + f.path, nil
}

// variable names a placeholder. The prefix keeps it apart from outcome names.
func variable(name string) string { return "$v_" + strings.ReplaceAll(name, ".", "_") }

func minutes(d time.Duration) string {
	if d%time.Hour == 0 {
		return fmt.Sprintf("%dh", d/time.Hour)
	}
	return fmt.Sprintf("%dm", d/time.Minute)
}

// ManifestFile lists the rules with what a deployment needs to know.
const ManifestFile = "manifest.json"

// entry is one line of the manifest. deploy/secops reads it.
type entry struct {
	Name         string `json:"name"`
	ID           string `json:"id"`
	Title        string `json:"title"`
	File         string `json:"file"`
	Source       string `json:"source"`
	Severity     string `json:"severity"`
	RunFrequency string `json:"run_frequency"`
}

// Bundle returns one .yaral file per rule and the manifest for Terraform.
func (b backend) Bundle(rs []*rules.Rule) ([]rules.Artifact, error) {
	slugs, err := ruleutil.Slugs(rs)
	if err != nil {
		return nil, err
	}
	entries := []entry{}
	arts := make([]rules.Artifact, 1, len(rs)+1)
	names := map[string]bool{}
	for i, r := range rs {
		text, err := b.Query(r)
		if err != nil {
			return nil, fmt.Errorf("%q: %w", r.Name, err)
		}
		name := ruleRE.FindStringSubmatch(text)[1]
		if names[name] {
			return nil, fmt.Errorf("two rules are named %q", name)
		}
		names[name] = true
		freq, err := runFrequency(text)
		if err != nil {
			return nil, fmt.Errorf("%q: %w", r.Name, err)
		}
		file := "rules/" + slugs[i] + ".yaral"
		entries = append(entries, entry{name, r.ID, r.Name, file, string(r.Source), r.Severity, freq})
		arts = append(arts, rules.Artifact{Path: file, Content: []byte(text + "\n")})
	}
	var doc bytes.Buffer
	enc := json.NewEncoder(&doc)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(map[string]any{"rules": entries}); err != nil {
		return nil, err
	}
	arts[0] = rules.Artifact{Path: ManifestFile, Content: doc.Bytes()}
	return arts, nil
}

var (
	matchRE  = regexp.MustCompile(`(?m)^\s*match\s*:`)
	windowRE = regexp.MustCompile(`\b(?:over|by)\s+(\d{1,4})\s*([mhd])\b`)
)

// runFrequency follows the table of allowed values: LIVE is for rules without a
// match section, LIVE_CUSTOMIZABLE for windows below one hour and
// HOURLY_CUSTOMIZABLE for windows up to two days.
// https://docs.cloud.google.com/chronicle/docs/reference/rest/v1/projects.locations.instances.rules
func runFrequency(text string) (string, error) {
	at := matchRE.FindStringIndex(text)
	if at == nil {
		return "LIVE", nil
	}
	m := windowRE.FindStringSubmatch(text[at[1]:])
	if m == nil {
		return "", fmt.Errorf("the match section has no window")
	}
	d, err := time.ParseDuration(m[1] + strings.Replace(m[2], "d", "h", 1))
	if err != nil {
		return "", err
	}
	if m[2] == "d" {
		d *= 24
	}
	if d < time.Hour {
		return "LIVE_CUSTOMIZABLE", nil
	}
	return "HOURLY_CUSTOMIZABLE", nil
}
