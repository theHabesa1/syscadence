// Package gcp compiles rules to alert policies of Google Cloud Monitoring, for
// customers who have Cloud Logging but not Google Security Operations.
//
// A rule about one event becomes a log-based alert policy. A rule with a
// threshold becomes a SQL-based alert policy, which needs a log bucket with
// Observability Analytics and a linked BigQuery dataset.
package gcp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/theHabesa1/syscadence/internal/rules"
	"github.com/theHabesa1/syscadence/internal/rules/gcp/ruleutil"
)

// Name is the key of this backend in Rule.Native and Rule.Exclude.
const Name = "gcp"

type backend struct{}

// New returns the Google Cloud Monitoring backend.
func New() rules.Backend { return backend{} }

func (backend) Name() string { return Name }

// Query renders the filter or the SQL of one rule. SQL reads from
// ViewPlaceholder.
func (backend) Query(r *rules.Rule) (string, error) {
	q, err := compile(r)
	if err != nil {
		return "", err
	}
	return q.text, nil
}

type query struct {
	text string
	// period is set for SQL and zero for a filter.
	period time.Duration
}

func (q query) isSQL() bool { return q.period > 0 }

var sqlRE = regexp.MustCompile(`(?i)^\s*(?:WITH|SELECT)\s`)

func compile(r *rules.Rule) (query, error) {
	native, err := ruleutil.Prepare(r, Name)
	if err != nil {
		return query{}, err
	}
	if native != "" {
		return nativeQuery(r, strings.ReplaceAll(native, "\r\n", "\n"))
	}
	s, ok := sources[r.Source]
	if !ok {
		return query{}, ruleutil.Unsupported("Cloud Logging has no common format for %s logs; send Syscadence verdicts there instead", r.Source)
	}
	if r.Threshold == nil {
		text, err := s.filterFor(r.Match)
		return query{text: text}, err
	}
	p, err := period(r.Threshold.Window)
	if err != nil {
		return query{}, err
	}
	text, err := s.sqlFor(r.Match, r.Threshold)
	return query{text, p}, err
}

func nativeQuery(r *rules.Rule, text string) (query, error) {
	if !sqlRE.MatchString(text) {
		text, err := checkFilter(text)
		return query{text: text}, err
	}
	if !strings.Contains(text, ViewPlaceholder) {
		return query{}, fmt.Errorf("the native SQL does not read from %s", ViewPlaceholder)
	}
	return query{text, time.Hour}, nil
}

// policy is the JSON form of an AlertPolicy.
// https://docs.cloud.google.com/monitoring/api/ref_v3/rest/v3/projects.alertPolicies
type policy struct {
	DisplayName   string            `json:"displayName"`
	Documentation documentation     `json:"documentation"`
	UserLabels    map[string]string `json:"userLabels"`
	Combiner      string            `json:"combiner"`
	Conditions    []condition       `json:"conditions"`
	AlertStrategy strategy          `json:"alertStrategy"`
	Severity      string            `json:"severity"`
	Enabled       bool              `json:"enabled"`
}

type documentation struct {
	Content  string `json:"content"`
	MimeType string `json:"mimeType"`
}

type condition struct {
	DisplayName string      `json:"displayName"`
	MatchedLog  *matchedLog `json:"conditionMatchedLog,omitempty"`
	SQL         *sqlTest    `json:"conditionSql,omitempty"`
}

type matchedLog struct {
	Filter          string            `json:"filter"`
	LabelExtractors map[string]string `json:"labelExtractors,omitempty"`
}

type sqlTest struct {
	Query   string `json:"query"`
	Minutes struct {
		Periodicity int `json:"periodicity"`
	} `json:"minutes"`
	RowCountTest struct {
		Comparison string `json:"comparison"`
		Threshold  int    `json:"threshold"`
	} `json:"rowCountTest"`
}

type strategy struct {
	RateLimit *rateLimit `json:"notificationRateLimit,omitempty"`
	AutoClose string     `json:"autoClose"`
}

type rateLimit struct {
	Period string `json:"period"`
}

// Google has three severities.
var severities = map[string]string{"low": "WARNING", "medium": "WARNING", "high": "ERROR", "critical": "CRITICAL"}

func newPolicy(r *rules.Rule) (policy, error) {
	q, err := compile(r)
	if err != nil {
		return policy{}, err
	}
	sev, ok := severities[r.Severity]
	if !ok {
		return policy{}, fmt.Errorf("severity %q is unknown", r.Severity)
	}
	p := policy{
		DisplayName:   "Syscadence: " + r.Name,
		Documentation: documentation{describe(r, q), "text/markdown"},
		UserLabels:    map[string]string{"product": "syscadence", "rule_id": r.ID},
		Combiner:      "OR",
		AlertStrategy: strategy{AutoClose: "604800s"},
		Severity:      sev,
	}
	c := condition{DisplayName: r.Name}
	if q.isSQL() {
		t := &sqlTest{Query: q.text}
		t.Minutes.Periodicity = int(q.period / time.Minute)
		t.RowCountTest.Comparison = "COMPARISON_GT"
		c.SQL = t
	} else {
		c.MatchedLog = &matchedLog{q.text, sources[r.Source].labels}
		// A log-based policy must limit its notifications. Five minutes is the
		// value of Google's own example.
		p.AlertStrategy.RateLimit = &rateLimit{"300s"}
	}
	p.Conditions = []condition{c}
	return p, nil
}

// maxDocumentation is the limit in characters; the limit in bytes is higher.
const maxDocumentation = 8000

func describe(r *rules.Rule, q query) string {
	var b strings.Builder
	b.WriteString(strings.Join(strings.Fields(r.Description), " "))
	fmt.Fprintf(&b, "\n\n**ATT&CK:** %s. **Rule severity:** %s.", strings.Join(r.Attack, ", "), r.Severity)
	if len(r.FalsePositives) > 0 {
		b.WriteString("\n\n**Known benign causes:** " + strings.Join(r.FalsePositives, "; "))
	}
	if q.isSQL() {
		fmt.Fprintf(&b, "\n\n**Limit:** this policy checks separate periods of %d minutes. Events on both sides of the edge between two periods are not added up.", q.period/time.Minute)
	}
	for _, ref := range r.References {
		b.WriteString("\n\n" + ref)
	}
	text := []rune(b.String())
	return string(text[:min(len(text), maxDocumentation)])
}

// ManifestFile lists the policies for Terraform.
const ManifestFile = "manifest.json"

// entry is one line of the manifest. deploy/gcp reads it.
type entry struct {
	Name     string `json:"name"`
	ID       string `json:"id"`
	File     string `json:"file"`
	Source   string `json:"source"`
	Type     string `json:"type"` // log or sql
	Severity string `json:"severity"`
}

// Bundle returns one AlertPolicy in JSON per rule and the manifest. A policy with
// a filter can be created with gcloud as it is. SQL needs ViewPlaceholder
// replaced first, which the Terraform in deploy/gcp does.
func (backend) Bundle(rs []*rules.Rule) ([]rules.Artifact, error) {
	slugs, err := ruleutil.Slugs(rs)
	if err != nil {
		return nil, err
	}
	entries := []entry{}
	arts := make([]rules.Artifact, 1, len(rs)+1)
	for i, r := range rs {
		p, err := newPolicy(r)
		if err != nil {
			return nil, fmt.Errorf("%q: %w", r.Name, err)
		}
		doc, err := encode(p)
		if err != nil {
			return nil, err
		}
		file, typ := "policies/"+slugs[i]+".json", "log"
		if p.Conditions[0].SQL != nil {
			typ = "sql"
		}
		entries = append(entries, entry{slugs[i], r.ID, file, string(r.Source), typ, r.Severity})
		arts = append(arts, rules.Artifact{Path: file, Content: doc})
	}
	doc, err := encode(map[string]any{"policies": entries})
	if err != nil {
		return nil, err
	}
	arts[0] = rules.Artifact{Path: ManifestFile, Content: doc}
	return arts, nil
}

func encode(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}
