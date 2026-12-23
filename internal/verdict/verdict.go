// Package verdict defines what the engines report: one explained finding per
// session, not one alert per event. SIEMs throttle and bill per event, and an
// analyst needs the story rather than its pieces.
package verdict

import (
	"slices"
	"time"

	"github.com/theHabesa1/syscadence/internal/event"
)

// Schema identifies the JSON encoding. Field names are part of the public
// contract: every compiled SIEM rule refers to them.
const Schema = "syscadence.verdict/v1"

// Vendor and EventKind are constant fields that SIEM rules use to find our
// records in a shared log.
const (
	Vendor    = "syscadence"
	EventKind = "verdict"
)

// Class is the outcome of the two-axis decision.
type Class string

const (
	// AgenticAttack: the session is driven like an LLM agent AND does
	// offensive work.
	AgenticAttack Class = "agentic-attack"
	// OffensiveActivity: offensive work without enough evidence of an agent.
	OffensiveActivity Class = "offensive-activity"
	// AgentActive: an LLM agent is driving a shell, with no offensive evidence.
	// This is an inventory record, not an alert, unless the host is a server.
	AgentActive Class = "ai-agent-active"
)

// Severity uses the five levels every target SIEM can express.
type Severity string

const (
	Informational Severity = "informational"
	Low           Severity = "low"
	Medium        Severity = "medium"
	High          Severity = "high"
	Critical      Severity = "critical"
)

var severityRank = map[Severity]int{Informational: 1, Low: 2, Medium: 3, High: 4, Critical: 5}

// Rank orders severities from 1 (informational) to 5 (critical); 0 is unknown.
func (s Severity) Rank() int { return severityRank[s] }

// Axis is the question a signal helps to answer.
type Axis string

const (
	AxisAgent     Axis = "agent"     // is a model driving this session?
	AxisOffensive Axis = "offensive" // is the session doing offensive work?
)

// Signal is one piece of evidence with its contribution to the score.
type Signal struct {
	ID       string   `json:"id"`
	Axis     Axis     `json:"axis"`
	Weight   float64  `json:"weight"`             // the most this signal can add, 0 to 1
	Strength float64  `json:"strength"`           // how strongly it was observed, 0 to 1
	Summary  string   `json:"summary"`            // one sentence for the analyst
	Evidence []string `json:"evidence,omitempty"` // redacted samples, at most five
	Attack   []string `json:"attack,omitempty"`   // MITRE ATT&CK technique ids
	// Sources is how many independent observations the signal rests on; zero
	// means one. The policy counts sources, so that five unrelated attack tools
	// are not treated like one tool name.
	Sources int `json:"sources,omitempty"`
}

// Framework names a known tool when its own artefacts were seen. It labels a
// verdict; it is never needed for one.
type Framework struct {
	Name       string `json:"name"`
	Confidence string `json:"confidence"` // low, medium, high
	Evidence   string `json:"evidence,omitempty"`
}

// Metrics are the raw measurements behind the signals, for dashboards and
// threshold tuning.
type Metrics struct {
	Commands         int      `json:"commands"`
	DistinctCommands int      `json:"distinct_commands"`
	Failed           int      `json:"failed"`
	ThinkGaps        int      `json:"think_gaps"`
	ThinkGapP50Ms    int64    `json:"think_gap_p50_ms"`
	ThinkGapP90Ms    int64    `json:"think_gap_p90_ms"`
	RetryMutations   int      `json:"retry_mutations"`
	Tools            []string `json:"tools,omitempty"`
	ToolClasses      []string `json:"tool_classes,omitempty"`
	SecretKinds      []string `json:"secret_kinds,omitempty"`
	Destinations     int      `json:"destinations"`
	LLMEndpoints     []string `json:"llm_endpoints,omitempty"`
	// Cloud sessions only.
	CloudActions  int `json:"cloud_actions,omitempty"`
	CloudServices int `json:"cloud_services,omitempty"`
	CloudDenied   int `json:"cloud_denied,omitempty"`
}

// Verdict is one finding about one session.
type Verdict struct {
	Schema    string `json:"schema"`
	Vendor    string `json:"vendor"`
	EventKind string `json:"event_kind"`
	Version   string `json:"sensor_version,omitempty"`

	// ID is stable for a session and class, so SIEMs can update a finding
	// instead of opening a new one. Revision grows with each update.
	ID        string `json:"id"`
	Revision  int    `json:"revision"`
	SessionID string `json:"session_id"`

	Class          Class    `json:"class"`
	Severity       Severity `json:"severity"`
	Score          int      `json:"score"`           // 0 to 100
	AgentScore     int      `json:"agent_score"`     // 0 to 100
	OffensiveScore int      `json:"offensive_score"` // 0 to 100
	Title          string   `json:"title"`
	Summary        string   `json:"summary"`

	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
	EmittedAt time.Time `json:"emitted_at"`

	Host      event.Host       `json:"host"`
	HostRole  string           `json:"host_role,omitempty"` // server, workstation, ci
	Root      *event.Process   `json:"root,omitempty"`      // the session's root process, redacted
	Container *event.Container `json:"container,omitempty"`
	Cloud     *event.Cloud     `json:"cloud,omitempty"` // identity fields only, for cloud sessions

	Framework *Framework `json:"framework,omitempty"`
	Signals   []Signal   `json:"signals"`
	Attack    []string   `json:"attack,omitempty"` // union of the signals' techniques, sorted
	Metrics   Metrics    `json:"metrics"`
	Sensors   []string   `json:"sensors,omitempty"`
}

// SignalIDs returns the ids of all signals in order.
func (v *Verdict) SignalIDs() []string {
	ids := make([]string, len(v.Signals))
	for i, s := range v.Signals {
		ids[i] = s.ID
	}
	return ids
}

// Finish fills the constant and derived fields. Engines call it last.
func (v *Verdict) Finish() {
	v.Schema, v.Vendor, v.EventKind = Schema, Vendor, EventKind
	var all []string
	for _, s := range v.Signals {
		all = append(all, s.Attack...)
	}
	slices.Sort(all)
	v.Attack = slices.Compact(all)
}
