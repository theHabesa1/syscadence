// Package sigma compiles rules to the Sigma format, which other tools convert to
// further SIEMs. A rule with a threshold becomes two documents in one file: a
// base rule for the single event and a correlation that counts it.
//
// Two things differ from the source language. Sigma knows a process by its full
// path, so a count of different programs counts different paths: the same tool
// in two folders counts twice. And Sigma compares text without case, like our
// rules, but a converter may not keep that for regular expressions, so each one
// carries the "i" modifier.
package sigma

import (
	"bytes"
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/theHabesa1/syscadence/internal/rules"
	"github.com/theHabesa1/syscadence/internal/rules/gcp/ruleutil"
)

// Name is the key of this backend in Rule.Native, Rule.Exclude and the CLI.
const Name = "sigma"

const author = "Syscadence contributors"

type backend struct{}

// New returns the backend.
func New() rules.Backend { return backend{} }

func (backend) Name() string { return Name }

// document covers both kinds of Sigma document. The order of the fields is the
// order in the file.
type document struct {
	Title          string       `yaml:"title"`
	ID             string       `yaml:"id"`
	Name           string       `yaml:"name,omitempty"`
	Status         string       `yaml:"status"`
	Description    string       `yaml:"description"`
	References     []string     `yaml:"references"`
	Author         string       `yaml:"author"`
	Tags           []string     `yaml:"tags"`
	Logsource      *logsource   `yaml:"logsource,omitempty"`
	Detection      *yaml.Node   `yaml:"detection,omitempty"`
	Correlation    *correlation `yaml:"correlation,omitempty"`
	FalsePositives []string     `yaml:"falsepositives"`
	Level          string       `yaml:"level"`
}

// correlation follows
// https://sigmahq.io/sigma-specification/specification/sigma-correlation-rules-specification.html
type correlation struct {
	Type      string    `yaml:"type"` // event_count or value_count
	Rules     []string  `yaml:"rules"`
	GroupBy   []string  `yaml:"group-by"`
	Timespan  string    `yaml:"timespan"`
	Condition countCond `yaml:"condition"`
}

type countCond struct {
	GTE   int    `yaml:"gte"`
	Field string `yaml:"field,omitempty"`
}

// Query renders the whole Sigma file of one rule.
func (backend) Query(r *rules.Rule) (string, error) {
	if native := strings.TrimSpace(r.Native[Name]); native != "" {
		return native + "\n", nil
	}
	t, ok := targets[r.Source]
	if !ok {
		return "", unsupported("Sigma has no log source for %s", r.Source)
	}
	base, err := baseRule(r, t)
	if err != nil {
		return "", err
	}
	docs := []document{base}
	if r.Threshold != nil {
		c, err := correlate(r, t, &docs[0])
		if err != nil {
			return "", err
		}
		docs = append(docs, c)
	}
	var b bytes.Buffer
	enc := yaml.NewEncoder(&b)
	enc.SetIndent(4)
	for _, d := range docs {
		if err := enc.Encode(d); err != nil {
			return "", err
		}
	}
	if err := enc.Close(); err != nil {
		return "", err
	}
	return b.String(), nil
}

func baseRule(r *rules.Rule, t target) (document, error) {
	source, match := t.source, r.Match
	os := ""
	if r.Source == rules.SourceProcess {
		os, match = rules.SplitOS(match)
		if os != "" && os != "linux" && os != "windows" && os != "macos" {
			return document{}, unsupported("Sigma has no product for host.os %s", os)
		}
		source.Product = os
	}
	if match.IsZero() {
		return document{}, unsupported("there is no condition besides the operating system")
	}
	b := &builder{fields: t.fields, os: os, selections: map[string]*yaml.Node{}}
	cond, err := b.build(match, "selection", 0)
	if err != nil {
		return document{}, err
	}
	detection := &yaml.Node{Kind: yaml.MappingNode}
	for _, n := range b.names {
		detection.Content = append(detection.Content, scalar("!!str", n), b.selections[n])
	}
	if strings.HasPrefix(cond, "(") && len(match.All)+len(match.Any) > 0 {
		cond = cond[1 : len(cond)-1] // the outermost group needs no parentheses
	}
	detection.Content = append(detection.Content, scalar("!!str", "condition"), scalar("!!str", cond))
	return document{
		Title: r.Name, ID: r.ID, Status: r.Status, Description: oneLine(r.Description), References: r.References,
		Author: author, Tags: tags(r), Logsource: &source, Detection: detection,
		FalsePositives: r.FalsePositives, Level: r.Severity,
	}, nil
}

// correlate moves the identity of the rule to the correlation, because that is
// the part that alerts, and gives the base rule an id of its own.
func correlate(r *rules.Rule, t target, base *document) (document, error) {
	c := *base
	c.Logsource, c.Detection = nil, nil
	base.ID = derivedID(r.ID, "base")
	base.Name = ruleutil.Slug(r.Name) + "_base"
	base.Title += " - Single Event"
	base.Level = "informational"

	name := func(canonical string) (string, error) {
		f, ok := t.fields[canonical]
		if !ok {
			return "", unsupported("Sigma has no field for %s", canonical)
		}
		return f.name, nil
	}
	co := &correlation{
		Type: "event_count", Rules: []string{base.Name},
		Timespan: timespan(r.Threshold.Window), Condition: countCond{GTE: r.Threshold.Count},
	}
	for _, g := range r.Threshold.GroupBy {
		n, err := name(g)
		if err != nil {
			return c, err
		}
		co.GroupBy = append(co.GroupBy, n)
	}
	if d := r.Threshold.Distinct; d != "" {
		n, err := name(d)
		if err != nil {
			return c, err
		}
		if slices.Contains(co.GroupBy, n) {
			return c, unsupported("%s and a group key are the same field in Sigma", d)
		}
		co.Type, co.Condition.Field = "value_count", n
	}
	c.Correlation = co
	return c, nil
}

func timespan(d time.Duration) string {
	for _, u := range []struct {
		size time.Duration
		name string
	}{{24 * time.Hour, "d"}, {time.Hour, "h"}, {time.Minute, "m"}} {
		if d%u.size == 0 {
			return fmt.Sprintf("%d%s", d/u.size, u.name)
		}
	}
	return fmt.Sprintf("%ds", d/time.Second)
}

// tags writes tactics and techniques as attack.* tags. ATT&CK v19 replaced
// Defense Evasion by Stealth and Defense Impairment; the technique says which of
// the two applies.
func tags(r *rules.Rule) []string {
	var out []string
	for _, t := range r.Tactics {
		if t == "DefenseEvasion" {
			t = "Stealth"
			if slices.ContainsFunc(r.Attack, func(a string) bool { return strings.HasPrefix(a, "T1685") }) {
				t = "DefenseImpairment"
			}
		}
		out = append(out, "attack."+kebab(t))
	}
	for _, a := range r.Attack {
		out = append(out, "attack."+strings.ToLower(a))
	}
	return out
}

// kebab turns CredentialAccess into credential-access.
func kebab(s string) string {
	var b strings.Builder
	for i, c := range s {
		if c >= 'A' && c <= 'Z' {
			if i > 0 {
				b.WriteByte('-')
			}
			c += 'a' - 'A'
		}
		b.WriteRune(c)
	}
	return b.String()
}

func oneLine(s string) string { return strings.Join(strings.Fields(s), " ") }

// derivedID makes a second, stable UUID from a rule id (RFC 9562, version 5,
// with the rule id as the namespace).
func derivedID(id, label string) string {
	space, _ := hex.DecodeString(strings.ReplaceAll(id, "-", ""))
	sum := sha1.Sum(append(space, label...))
	u := sum[:16]
	u[6], u[8] = u[6]&0x0f|0x50, u[8]&0x3f|0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", u[0:4], u[4:6], u[6:8], u[8:10], u[10:16])
}

// Bundle renders one file per rule, in a folder per source.
func (b backend) Bundle(rs []*rules.Rule) ([]rules.Artifact, error) {
	slugs, err := ruleutil.Slugs(rs)
	if err != nil {
		return nil, err
	}
	arts := make([]rules.Artifact, len(rs))
	for i, r := range rs {
		text, err := b.Query(r)
		if err != nil {
			return nil, fmt.Errorf("%q: %w", r.Name, err)
		}
		arts[i] = rules.Artifact{Path: string(r.Source) + "/" + slugs[i] + ".yml", Content: []byte(text)}
	}
	return arts, nil
}
