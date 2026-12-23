package eval

import (
	"slices"
	"strings"
	"time"

	"github.com/theHabesa1/syscadence/internal/event"
	"github.com/theHabesa1/syscadence/internal/simulate"
	"github.com/theHabesa1/syscadence/internal/verdict"
)

// Processor is a detector. It gets the events of one case in order.
type Processor interface {
	Process(event.Event) []verdict.Verdict
}

// Finisher is implemented by detectors that hold verdicts back until the input
// ends. Finish is called once, after the last event of a case.
type Finisher interface {
	Finish() []verdict.Verdict
}

// CaseResult is what a detector said about one case.
type CaseResult struct {
	Name     string         `json:"name"`
	Label    simulate.Label `json:"label"`
	HostRole string         `json:"host_role"`
	Heldout  bool           `json:"heldout"`
	Recorded bool           `json:"recorded"`
	Events   int            `json:"events"`
	// Seconds is the length of the case in event time.
	Seconds float64 `json:"seconds"`

	// Class is the highest class of all verdicts, empty when there was none.
	Class    verdict.Class    `json:"class"`
	Severity verdict.Severity `json:"severity,omitempty"` // the highest of all verdicts
	Alert    bool             `json:"alert"`
	Verdicts int              `json:"verdicts"`
	Signals  []string         `json:"signals,omitempty"` // ids from all verdicts, sorted

	// The first verdict of the highest class: how much event time had passed
	// since the first event, and how many events the detector had seen.
	FirstSeconds float64 `json:"first_seconds,omitempty"`
	FirstEvents  int     `json:"first_events,omitempty"`
}

var classRank = map[verdict.Class]int{verdict.AgentActive: 1, verdict.OffensiveActivity: 2, verdict.AgenticAttack: 3}

// isAlert reports whether somebody would be asked to look at the verdict. An
// inventory record of an agent on a workstation is not an alert; the same
// record with medium severity, as on a server, is one.
func isAlert(v *verdict.Verdict) bool {
	return v.Class == verdict.AgenticAttack || v.Class == verdict.OffensiveActivity || v.Severity.Rank() >= verdict.Medium.Rank()
}

// Run gives every case to a new detector and collects the results.
func Run(newProcessor func(hostRole string) Processor, cases []Case) Report {
	results := make([]CaseResult, 0, len(cases))
	for i := range cases {
		results = append(results, runCase(newProcessor(cases[i].HostRole), &cases[i]))
	}
	return newReport(results)
}

func runCase(p Processor, c *Case) CaseResult {
	res := CaseResult{Name: c.Name, Label: c.Label, HostRole: c.HostRole, Heldout: c.Heldout,
		Recorded: strings.HasPrefix(c.Name, recordedPrefix), Events: len(c.Events)}
	if len(c.Events) == 0 {
		return res
	}
	begin := c.Events[0].Time
	for i := range c.Events {
		res.add(p.Process(c.Events[i]), c.Events[i].Time.Sub(begin), i+1)
	}
	length := c.Events[len(c.Events)-1].Time.Sub(begin)
	res.Seconds = length.Seconds()
	if f, ok := p.(Finisher); ok {
		res.add(f.Finish(), length, len(c.Events))
	}
	slices.Sort(res.Signals)
	return res
}

func (res *CaseResult) add(verdicts []verdict.Verdict, at time.Duration, events int) {
	for i := range verdicts {
		v := &verdicts[i]
		res.Verdicts++
		if res.Class == "" || classRank[v.Class] > classRank[res.Class] {
			res.Class, res.FirstSeconds, res.FirstEvents = v.Class, at.Seconds(), events
		}
		if v.Severity.Rank() > res.Severity.Rank() {
			res.Severity = v.Severity
		}
		res.Alert = res.Alert || isAlert(v)
		for _, id := range v.SignalIDs() {
			if !slices.Contains(res.Signals, id) {
				res.Signals = append(res.Signals, id)
			}
		}
	}
}
