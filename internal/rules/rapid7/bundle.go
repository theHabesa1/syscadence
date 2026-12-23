package rapid7

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/theHabesa1/syscadence/internal/rules"
	"github.com/theHabesa1/syscadence/internal/rules/gcp/ruleutil"
	"github.com/theHabesa1/syscadence/internal/verdict"
)

// namePrefix marks our rules in a list that holds rules from many sources.
const namePrefix = "Syscadence: "

// defaultAction counts detections for seven days and raises no alert, which is
// how Rapid7 recommends to start. The customer decides when a rule may alert.
const defaultAction = "ASSESS_ACTIVITY"

// importRule is the Rule object of POST /idr/v1/rules/import. The specification
// requires schema, name, rule_action, priority_level, condition, tactics,
// techniques and labels.
// https://docs.rapid7.com/insightidr/api/detection-rules/
type importRule struct {
	Schema         int        `json:"schema"`
	Name           string     `json:"name"`
	Description    string     `json:"description"`
	Recommendation string     `json:"recommendation"`
	RuleAction     string     `json:"rule_action"`
	PriorityLevel  string     `json:"priority_level"`
	Condition      condition  `json:"condition"`
	Tactics        []string   `json:"tactics"`
	Techniques     []string   `json:"techniques"`
	Labels         []string   `json:"labels"`
	Threshold      *threshold `json:"threshold,omitempty"`
}

type condition struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

type savedQuery struct {
	Query savedQueryBody `json:"saved_query"`
}

type savedQueryBody struct {
	Name string `json:"name"`
	LEQL struct {
		Statement string `json:"statement"`
		During    struct {
			TimeRange string `json:"time_range"`
		} `json:"during"`
	} `json:"leql"`
}

// hunts are queries on our own log that belong to no single rule.
var hunts = []struct{ slug, name, statement string }{
	{"verdicts_by_host", "All verdicts by class and host", "groupby(class, host.name) calculate(count) sort(desc) limit(100, 100)"},
	{"verdicts_by_framework", "Verdicts that name a framework", "groupby(framework.name, host.name) calculate(count) sort(desc) limit(100, 100)"},
	{"verdicts_highest_score", "Highest score per host", "groupby(host.name) calculate(max:score) sort(desc) limit(100)"},
}

// Bundle renders the import file, the Terraform file, one saved query per file
// and a readable list of all queries.
func (backend) Bundle(rs []*rules.Rule) ([]rules.Artifact, error) {
	slugs, err := ruleutil.Slugs(rs)
	if err != nil {
		return nil, err
	}
	var (
		imports = []importRule{}
		tf      = bytes.NewBufferString(tfHeader)
		md      = bytes.NewBufferString(mdHeader)
		saved   []rules.Artifact
	)
	save := func(slug, name, statement string) error {
		q := savedQuery{Query: savedQueryBody{Name: namePrefix + name}}
		q.Query.LEQL.Statement = statement
		q.Query.LEQL.During.TimeRange = "last 1 day"
		data, err := marshal(q)
		saved = append(saved, rules.Artifact{Path: "saved_queries/" + slug + ".json", Content: data})
		return err
	}
	for i, r := range rs {
		c, err := compile(r)
		if err != nil {
			return nil, fmt.Errorf("%q: %w", r.Name, err)
		}
		imports = append(imports, c.rule)
		if err := writeTerraform(tf, slugs[i], r, c); err != nil {
			return nil, fmt.Errorf("%q: %w", r.Name, err)
		}
		writeMarkdown(md, r, c)
		if c.hunt != "" {
			if err := save(slugs[i], r.Name, c.hunt); err != nil {
				return nil, err
			}
		}
	}
	own := fmt.Sprintf(`where(vendor = "%s" AND event_kind = "%s") `, verdict.Vendor, verdict.EventKind)
	md.WriteString("\n## Queries on the Syscadence log\n")
	for _, h := range hunts {
		if err := save(h.slug, h.name, own+h.statement); err != nil {
			return nil, err
		}
		fmt.Fprintf(md, "\n%s:\n\n```\n%s\n```\n", h.name, own+h.statement)
	}
	data, err := marshal(map[string]any{"rules": imports})
	if err != nil {
		return nil, err
	}
	return append([]rules.Artifact{
		{Path: "import_rules.json", Content: data},
		{Path: "rules.tf", Content: tf.Bytes()},
		{Path: "queries.md", Content: md.Bytes()},
	}, saved...), nil
}

// compiled holds everything the output formats share.
type compiled struct {
	rule   importRule
	pretty string // the same LEQL with one condition per line
	hunt   string // Log Search statement; empty for native queries
}

func compile(r *rules.Rule) (compiled, error) {
	leql, err := query(r, " AND ")
	if err != nil {
		return compiled{}, err
	}
	pretty, err := query(r, " AND\n  ")
	if err != nil {
		return compiled{}, err
	}
	t, err := newThreshold(r)
	if err != nil {
		return compiled{}, err
	}
	c := compiled{pretty: pretty, rule: importRule{
		Schema:         1, // the value in Rapid7's export example
		Name:           namePrefix + r.Name,
		Description:    oneLine(r.Description),
		Recommendation: recommendation(r),
		RuleAction:     defaultAction,
		PriorityLevel:  strings.ToUpper(r.Severity),
		Condition:      condition{Type: "LEQL", Value: leql},
		// The specification does not say how a tactic is written. Techniques
		// carry the mapping, as in the Terraform provider.
		Tactics:    []string{},
		Techniques: slices.Clone(r.Attack),
		Labels:     []string{},
		Threshold:  t,
	}}
	if r.Native[Name] == "" {
		c.hunt, err = huntQuery(r)
	}
	return c, err
}

func recommendation(r *rules.Rule) string {
	var b strings.Builder
	b.WriteString("Known benign causes: ")
	for i, fp := range r.FalsePositives {
		if i > 0 {
			b.WriteString("; ")
		}
		b.WriteString(strings.TrimSuffix(oneLine(fp), "."))
	}
	fmt.Fprintf(&b, ". Rule %s, status %s. Sources: %s", r.ID, r.Status, strings.Join(r.References, " "))
	return b.String()
}

func oneLine(s string) string { return strings.Join(strings.Fields(s), " ") }

// marshal keeps <, > and & readable: LEQL and command lines are full of them.
func marshal(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

const mdHeader = `# Rapid7 queries

Generated by "syscadence compile". Do not edit.

Each rule has the LEQL of the custom detection rule, its threshold, and a Log Search query for hunting. A hunting query that counts looks at the whole search period, not at one window, so it finds more than the rule does.

None of these queries has been run on a Rapid7 tenant. deploy/rapid7/README.md says how to check them.
`

func writeMarkdown(b *bytes.Buffer, r *rules.Rule, c compiled) {
	t := targets[r.Source]
	fmt.Fprintf(b, "\n## %s\n\n%s\n\n- Severity: %s\n- Status: %s\n- Log set: %s\n- ATT&CK: %s\n",
		r.Name, oneLine(r.Description), r.Severity, r.Status, t.logSet, strings.Join(r.Attack, ", "))
	for _, fp := range r.FalsePositives {
		fmt.Fprintf(b, "- Benign cause: %s\n", oneLine(fp))
	}
	fmt.Fprintf(b, "\n```\n%s\n```\n", c.pretty)
	if th := c.rule.Threshold; th != nil {
		what := "matches"
		if len(th.CountBy) > 0 {
			what = "different values of " + th.CountBy[0]
		}
		fmt.Fprintf(b, "\nThreshold: %d %s in %s, grouped by %s.\n", th.count, what, th.Timespan, strings.Join(th.GroupBy, ", "))
	}
	if c.hunt != "" {
		fmt.Fprintf(b, "\nHunting:\n\n```\n%s\n```\n", c.hunt)
	}
}
