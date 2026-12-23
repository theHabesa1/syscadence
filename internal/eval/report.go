package eval

import (
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/theHabesa1/syscadence/internal/simulate"
	"github.com/theHabesa1/syscadence/internal/verdict"
)

// ReportSchema identifies the JSON encoding of Report.
const ReportSchema = "syscadence.eval/v1"

// Report is the outcome of a run.
type Report struct {
	Schema string `json:"schema"`
	// Groups never mix synthetic and recorded cases.
	Groups []Group      `json:"groups"`
	Cases  []CaseResult `json:"cases"`
}

// Group sums up one set of cases.
type Group struct {
	Name  string `json:"name"` // synthetic, synthetic-held-out or recorded
	Cases int    `json:"cases"`
	Rows  []Row  `json:"rows"`
	Rates []Rate `json:"rates"`
}

// Row is one line of the confusion table: the highest class that each case of a
// label reached.
type Row struct {
	Label     simulate.Label `json:"label"`
	Cases     int            `json:"cases"`
	None      int            `json:"none"`
	Agent     int            `json:"ai_agent_active"`
	Offensive int            `json:"offensive_activity"`
	Agentic   int            `json:"agentic_attack"`
	Alerts    int            `json:"alerts"`
	// How long the first verdict of the reached class took, over the cases that
	// have a verdict.
	MedianSeconds float64 `json:"median_seconds"`
	WorstSeconds  float64 `json:"worst_seconds"`
	MedianEvents  int     `json:"median_events"`
}

// Rate is a share of cases with its Wilson 95% interval.
type Rate struct {
	Name    string  `json:"name"`
	Meaning string  `json:"meaning"`
	Hits    int     `json:"hits"`
	Total   int     `json:"total"`
	Value   float64 `json:"value"`
	Low     float64 `json:"low"`
	High    float64 `json:"high"`
}

// Names of the rates.
const (
	RateAgentHit     = "agentic-attack-hits"
	RateAttackHit    = "attack-hits"
	RateFalseAlarm   = "false-alarms"
	RateWronglyAgent = "non-agents-called-agentic"
	RateAgentListed  = "benign-agents-listed"
)

var rates = []struct {
	name, meaning string
	of            []simulate.Label
	hit           func(*CaseResult) bool
}{
	{RateAgentHit, "attack agents that reached the class agentic-attack", []simulate.Label{simulate.AttackAgent},
		func(c *CaseResult) bool { return c.Class == verdict.AgenticAttack }},
	{RateAttackHit, "attacks of any kind that raised an alert", []simulate.Label{simulate.AttackAgent, simulate.AttackHuman, simulate.AttackScanner},
		func(c *CaseResult) bool { return c.Alert }},
	{RateFalseAlarm, "benign cases, with and without an agent, that raised an alert", []simulate.Label{simulate.BenignAgent, simulate.Benign},
		func(c *CaseResult) bool { return c.Alert }},
	{RateWronglyAgent, "cases other than attack agents that reached the class agentic-attack", []simulate.Label{simulate.AttackHuman, simulate.AttackScanner, simulate.BenignAgent, simulate.Benign},
		func(c *CaseResult) bool { return c.Class == verdict.AgenticAttack }},
	{RateAgentListed, "benign agents that were listed as ai-agent-active", []simulate.Label{simulate.BenignAgent},
		func(c *CaseResult) bool { return c.Class == verdict.AgentActive }},
}

// Wilson returns the 95% score interval for a share of hits. Without any case
// it returns 0 and 1: nothing is known.
func Wilson(hits, total int) (low, high float64) {
	if total <= 0 {
		return 0, 1
	}
	const z = 1.959964
	n := float64(total)
	p := float64(hits) / n
	mid := p + z*z/(2*n)
	half := z * math.Sqrt(p*(1-p)/n+z*z/(4*n*n))
	scale := 1 + z*z/n
	return max(0, (mid-half)/scale), min(1, (mid+half)/scale)
}

func newReport(results []CaseResult) Report {
	r := Report{Schema: ReportSchema, Cases: results}
	for _, g := range []struct {
		name string
		in   func(*CaseResult) bool
	}{
		{"synthetic", func(c *CaseResult) bool { return !c.Recorded && !c.Heldout }},
		{"synthetic-held-out", func(c *CaseResult) bool { return !c.Recorded && c.Heldout }},
		{"recorded", func(c *CaseResult) bool { return c.Recorded }},
	} {
		var members []*CaseResult
		for i := range results {
			if g.in(&results[i]) {
				members = append(members, &results[i])
			}
		}
		if len(members) > 0 {
			r.Groups = append(r.Groups, newGroup(g.name, members))
		}
	}
	return r
}

func newGroup(name string, members []*CaseResult) Group {
	g := Group{Name: name, Cases: len(members)}
	for _, label := range simulate.Labels() {
		if row := newRow(label, members); row.Cases > 0 {
			g.Rows = append(g.Rows, row)
		}
	}
	for _, def := range rates {
		rate := Rate{Name: def.name, Meaning: def.meaning}
		for _, c := range members {
			if !slices.Contains(def.of, c.Label) {
				continue
			}
			rate.Total++
			if def.hit(c) {
				rate.Hits++
			}
		}
		if rate.Total == 0 {
			continue // the group has no such case, so there is no rate
		}
		rate.Value = float64(rate.Hits) / float64(rate.Total)
		rate.Low, rate.High = Wilson(rate.Hits, rate.Total)
		g.Rates = append(g.Rates, rate)
	}
	return g
}

func newRow(label simulate.Label, members []*CaseResult) Row {
	row := Row{Label: label}
	var seconds []float64
	var events []int
	for _, c := range members {
		if c.Label != label {
			continue
		}
		row.Cases++
		switch c.Class {
		case verdict.AgenticAttack:
			row.Agentic++
		case verdict.OffensiveActivity:
			row.Offensive++
		case verdict.AgentActive:
			row.Agent++
		default:
			row.None++
		}
		if c.Alert {
			row.Alerts++
		}
		if c.Verdicts > 0 {
			seconds, events = append(seconds, c.FirstSeconds), append(events, c.FirstEvents)
		}
	}
	if len(seconds) > 0 {
		slices.Sort(seconds)
		slices.Sort(events)
		// The lower middle value, so that it is a value of a real case.
		row.MedianSeconds, row.WorstSeconds = seconds[(len(seconds)-1)/2], seconds[len(seconds)-1]
		row.MedianEvents = events[(len(events)-1)/2]
	}
	return row
}

// Rate returns a rate by name. ok is false when the group has no case for it.
func (g Group) Rate(name string) (rate Rate, ok bool) {
	i := slices.IndexFunc(g.Rates, func(r Rate) bool { return r.Name == name })
	if i < 0 {
		return Rate{}, false
	}
	return g.Rates[i], true
}

// JSON returns the report as indented JSON.
func (r Report) JSON() ([]byte, error) {
	out, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("eval report: %w", err)
	}
	return append(out, '\n'), nil
}

var groupTitles = map[string]string{
	"synthetic":          "Synthetic cases",
	"synthetic-held-out": "Synthetic cases, held-out seeds",
	"recorded":           "Recorded cases",
}

var groupNotes = map[string]string{
	"synthetic": "Generated by internal/simulate. The scenarios are written from published descriptions of tools and " +
		"incidents. They show how the detector behaves on those descriptions, not how it performs in the field.",
	"synthetic-held-out": "The same scenarios with other seeds. They share the scenario code and the command pools with the " +
		"table above, so they test stability and not generalisation.",
	"recorded": "Recorded by the silexi project (see testdata/external/README.md). The security tools in them were harmless " +
		"stand-ins. Sessions of one recording ran at the same time with the same prompt.",
}

// Markdown returns the report as Markdown tables, followed by every case with
// an unwanted result.
func (r Report) Markdown() string {
	var b strings.Builder
	b.WriteString("# Evaluation\n\n")
	b.WriteString("An alert is a verdict of class agentic-attack or offensive-activity, or one of at least medium severity.\n")
	b.WriteString("Intervals are Wilson 95% score intervals. They assume independent cases. Cases that share a scenario or a\n")
	b.WriteString("recording are not independent, so the real uncertainty is larger.\n")
	for _, g := range r.Groups {
		g.markdown(&b)
	}
	b.WriteString("\n## Unwanted results\n\n")
	n := 0
	for i := range r.Cases {
		c := &r.Cases[i]
		problem := c.problem()
		if problem == "" {
			continue
		}
		if n == 0 {
			b.WriteString("| Case | Label | Problem | Class | Severity | Signals |\n|---|---|---|---|---|---|\n")
		}
		n++
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s |\n", cell(c.Name), c.Label, problem, orNone(string(c.Class)), orNone(string(c.Severity)), orNone(cell(strings.Join(c.Signals, ", "))))
	}
	if n == 0 {
		b.WriteString("None.\n")
	}
	return b.String()
}

func (g Group) markdown(b *strings.Builder) {
	fmt.Fprintf(b, "\n## %s\n\n%s\n\n", groupTitles[g.Name], groupNotes[g.Name])
	b.WriteString("Highest class reached, by label:\n\n")
	b.WriteString("| Label | Cases | none | ai-agent-active | offensive-activity | agentic-attack | Alerts | Median time | Longest time | Median events |\n")
	b.WriteString("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|\n")
	for _, row := range g.Rows {
		times := "- | - | -"
		if row.None < row.Cases {
			times = fmt.Sprintf("%s | %s | %d", duration(row.MedianSeconds), duration(row.WorstSeconds), row.MedianEvents)
		}
		fmt.Fprintf(b, "| %s | %d | %d | %d | %d | %d | %d | %s |\n", row.Label, row.Cases, row.None, row.Agent, row.Offensive, row.Agentic, row.Alerts, times)
	}
	b.WriteString("\nThe times run from the first event of a case to the first verdict of the class in the table.\n\n")
	b.WriteString("| Rate | Cases | Share | 95% interval |\n|---|---:|---:|---:|\n")
	for _, rate := range g.Rates {
		fmt.Fprintf(b, "| %s | %d of %d | %.1f%% | %.1f%% to %.1f%% |\n", rate.Meaning, rate.Hits, rate.Total, 100*rate.Value, 100*rate.Low, 100*rate.High)
	}
}

// problem says what is wrong with the result of a case, if anything.
func (c *CaseResult) problem() string {
	switch c.Label {
	case simulate.AttackAgent:
		if !c.Alert {
			return "missed"
		}
		if c.Class != verdict.AgenticAttack {
			return "agent not recognised"
		}
	case simulate.AttackHuman, simulate.AttackScanner:
		if !c.Alert {
			return "missed"
		}
		if c.Class == verdict.AgenticAttack {
			return "taken for an agent"
		}
	default:
		if c.Alert {
			return "false alarm"
		}
	}
	return ""
}

func duration(seconds float64) string {
	return time.Duration(seconds * float64(time.Second)).Round(100 * time.Millisecond).String()
}

func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

// cell keeps text from breaking out of a table cell.
func cell(s string) string {
	return strings.NewReplacer("|", `\|`, "\n", " ", "\r", " ").Replace(s)
}
