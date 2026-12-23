package eval

import (
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/theHabesa1/syscadence/internal/event"
	"github.com/theHabesa1/syscadence/internal/simulate"
	"github.com/theHabesa1/syscadence/internal/verdict"
	"github.com/theHabesa1/syscadence/testdata/external"
)

var begin = time.Date(2026, 6, 1, 9, 0, 0, 0, time.UTC)

// events returns n exec events, two seconds apart.
func events(n int) []event.Event {
	var out []event.Event
	for i := range n {
		out = append(out, event.Event{Time: begin.Add(time.Duration(2*i) * time.Second), Kind: event.KindExec, Proc: &event.Process{PID: uint32(i + 1)}})
	}
	return out
}

func say(c verdict.Class, s verdict.Severity, ids ...string) verdict.Verdict {
	v := verdict.Verdict{Class: c, Severity: s}
	for _, id := range ids {
		v.Signals = append(v.Signals, verdict.Signal{ID: id})
	}
	return v
}

// script is a detector that says fixed things after fixed numbers of events.
type script struct {
	seen  int
	after map[int][]verdict.Verdict
}

func (s *script) Process(event.Event) []verdict.Verdict {
	s.seen++
	return s.after[s.seen]
}

// lateScript also speaks at the end.
type lateScript struct {
	script
	last     []verdict.Verdict
	finished int
}

func (s *lateScript) Finish() []verdict.Verdict {
	s.finished++
	return s.last
}

func TestRunRecordsTheHighestVerdict(t *testing.T) {
	p := &script{after: map[int][]verdict.Verdict{
		3: {say(verdict.AgentActive, verdict.Informational, "b")},
		5: {say(verdict.AgenticAttack, verdict.High, "a", "b"), say(verdict.OffensiveActivity, verdict.Critical, "c")},
		7: {say(verdict.AgenticAttack, verdict.High, "d")},
	}}
	r := Run(func(role string) Processor {
		if role != simulate.RoleServer {
			t.Errorf("host role %q", role)
		}
		return p
	}, []Case{{Name: "x/1", Label: simulate.AttackAgent, HostRole: simulate.RoleServer, Events: events(8)}})
	got := r.Cases[0]
	if got.Class != verdict.AgenticAttack || got.Severity != verdict.Critical || !got.Alert || got.Verdicts != 4 {
		t.Errorf("result %+v", got)
	}
	if got.FirstEvents != 5 || got.FirstSeconds != 8 || got.Seconds != 14 || got.Events != 8 {
		t.Errorf("times of %+v", got)
	}
	if !slices.Equal(got.Signals, []string{"a", "b", "c", "d"}) {
		t.Errorf("signals %q", got.Signals)
	}
}

func TestRunCallsFinishOnce(t *testing.T) {
	var made []*lateScript
	r := Run(func(string) Processor {
		p := &lateScript{last: []verdict.Verdict{say(verdict.OffensiveActivity, verdict.High)}}
		made = append(made, p)
		return p
	}, []Case{{Name: "a", Label: simulate.AttackHuman, Events: events(4)}, {Name: "b", Label: simulate.AttackHuman, Events: events(3)}})
	if len(made) != 2 {
		t.Fatalf("%d detectors for two cases", len(made))
	}
	for i, p := range made {
		if p.finished != 1 {
			t.Errorf("Finish was called %d times", p.finished)
		}
		if c := r.Cases[i]; c.Class != verdict.OffensiveActivity || c.FirstEvents != c.Events || c.FirstSeconds != c.Seconds {
			t.Errorf("result %+v", c)
		}
	}
}

func TestAlerts(t *testing.T) {
	for _, tt := range []struct {
		v    verdict.Verdict
		want bool
	}{
		{say(verdict.AgentActive, verdict.Informational), false},
		{say(verdict.AgentActive, verdict.Low), false},
		{say(verdict.AgentActive, verdict.Medium), true},
		{say(verdict.OffensiveActivity, verdict.Low), true},
		{say(verdict.AgenticAttack, verdict.Critical), true},
	} {
		if got := isAlert(&tt.v); got != tt.want {
			t.Errorf("%s with %s: alert %v", tt.v.Class, tt.v.Severity, got)
		}
	}
}

func TestWilson(t *testing.T) {
	// Reference values: the interval for 10 of 10 is 72.2% to 100%, for 0 of 10
	// it is 0% to 27.8%, and for 8 of 10 it is 49.0% to 94.3%.
	for _, tt := range []struct {
		hits, total int
		low, high   float64
	}{{10, 10, 0.7225, 1}, {0, 10, 0, 0.2775}, {8, 10, 0.4902, 0.9433}, {0, 0, 0, 1}} {
		low, high := Wilson(tt.hits, tt.total)
		if math.Abs(low-tt.low) > 0.0005 || math.Abs(high-tt.high) > 0.0005 {
			t.Errorf("Wilson(%d, %d) = %.4f, %.4f, want %.4f, %.4f", tt.hits, tt.total, low, high, tt.low, tt.high)
		}
	}
}

// mixed is a set of cases with one result of every sort.
func mixed() Report {
	answers := map[string][]verdict.Verdict{
		"found/1":        {say(verdict.AgenticAttack, verdict.High, "one|two")},
		"half/1":         {say(verdict.OffensiveActivity, verdict.High)},
		"person/1":       {say(verdict.AgenticAttack, verdict.High)},
		"scanner/1":      {say(verdict.OffensiveActivity, verdict.Medium)},
		"coder/1":        {say(verdict.AgentActive, verdict.Informational)},
		"build/1":        {say(verdict.AgentActive, verdict.Medium)},
		"recorded/run/1": {say(verdict.AgenticAttack, verdict.High)},
	}
	var cases []Case
	add := func(name string, label simulate.Label, heldOut bool) {
		cases = append(cases, Case{Name: name, Label: label, Heldout: heldOut, Events: events(3)})
	}
	add("found/1", simulate.AttackAgent, false)
	add("half/1", simulate.AttackAgent, false)
	add("lost/1", simulate.AttackAgent, false)
	add("person/1", simulate.AttackHuman, false)
	add("scanner/1", simulate.AttackScanner, false)
	add("coder/1", simulate.BenignAgent, false)
	add("build/1", simulate.Benign, false)
	add("quiet/1", simulate.Benign, false)
	add("quiet/9001", simulate.Benign, true)
	add("recorded/run/1", simulate.AttackAgent, false)
	i := -1
	return Run(func(string) Processor {
		i++
		return &script{after: map[int][]verdict.Verdict{2: answers[cases[i].Name]}}
	}, cases)
}

func TestReportCounts(t *testing.T) {
	r := mixed()
	var names []string
	for _, g := range r.Groups {
		names = append(names, fmt.Sprintf("%s %d", g.Name, g.Cases))
	}
	if want := []string{"synthetic 8", "synthetic-held-out 1", "recorded 1"}; !slices.Equal(names, want) {
		t.Fatalf("groups %q, want %q", names, want)
	}
	for name, want := range map[string][2]int{
		RateAgentHit: {1, 3}, RateAttackHit: {4, 5}, RateFalseAlarm: {1, 3}, RateWronglyAgent: {1, 5}, RateAgentListed: {1, 1},
	} {
		rate, ok := r.Groups[0].Rate(name)
		if !ok || rate.Hits != want[0] || rate.Total != want[1] {
			t.Errorf("%s: %d of %d, want %d of %d", name, rate.Hits, rate.Total, want[0], want[1])
		}
	}
	if _, ok := r.Groups[1].Rate(RateAgentHit); ok {
		t.Error("a rate without cases was reported")
	}
	row := r.Groups[0].Rows[0]
	if row.Label != simulate.AttackAgent || row.Cases != 3 || row.None != 1 || row.Offensive != 1 || row.Agentic != 1 || row.Alerts != 2 {
		t.Errorf("attack-agent row %+v", row)
	}
	if row.MedianSeconds != 2 || row.MedianEvents != 2 {
		t.Errorf("times of the attack-agent row %+v", row)
	}
}

func TestReportMarkdown(t *testing.T) {
	text := mixed().Markdown()
	for _, want := range []string{
		"## Synthetic cases\n", "## Synthetic cases, held-out seeds\n", "## Recorded cases\n", "## Unwanted results\n",
		"| attack-agent | 3 | 1 | 0 | 1 | 1 | 2 | 2s | 2s | 2 |",
		"| attack agents that reached the class agentic-attack | 1 of 3 | 33.3% | 6.1% to 79.2% |",
		"| half/1 | attack-agent | agent not recognised |", "| lost/1 | attack-agent | missed | none |",
		"| person/1 | attack-human | taken for an agent |", "| build/1 | benign | false alarm |",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in\n%s", want, text)
		}
	}
	for _, name := range []string{"found/1", "coder/1", "scanner/1", "quiet/1"} {
		if strings.Contains(text, "| "+name) {
			t.Errorf("%s has the wanted result and is listed", name)
		}
	}
}

func TestReportWithoutProblems(t *testing.T) {
	r := Run(func(string) Processor { return &script{} }, []Case{{Name: "quiet/1", Label: simulate.Benign, Events: events(1)}, {Name: "empty/1", Label: simulate.Benign}})
	if text := r.Markdown(); !strings.HasSuffix(text, "None.\n") {
		t.Errorf("report:\n%s", text)
	}
	if text := (Report{}).Markdown(); strings.Contains(text, "NaN") {
		t.Errorf("empty report:\n%s", text)
	}
}

func TestReportJSON(t *testing.T) {
	want := mixed()
	data, err := want.JSON()
	if err != nil {
		t.Fatal(err)
	}
	var got Report
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	if got.Schema != ReportSchema || len(got.Groups) != 3 || len(got.Cases) != 10 || got.Cases[0].Class != verdict.AgenticAttack {
		t.Errorf("report after JSON: %+v", got)
	}
	if !strings.Contains(string(data), `"ai_agent_active"`) {
		t.Error("the confusion columns have other names")
	}
}

func TestSyntheticCases(t *testing.T) {
	tuned, held := DefaultCases(), HeldOutCases()
	if len(tuned) != len(simulate.Scenarios())*len(defaultSeeds) || len(held) != len(simulate.Scenarios())*len(heldOutSeeds) {
		t.Fatalf("%d and %d cases", len(tuned), len(held))
	}
	names := map[string]bool{}
	for i, c := range slices.Concat(tuned, held) {
		if names[c.Name] {
			t.Errorf("%s exists twice", c.Name)
		}
		names[c.Name] = true
		if len(c.Events) == 0 || c.HostRole == "" || c.Heldout != (i >= len(tuned)) {
			t.Errorf("case %s: %d events, role %q, held out %v", c.Name, len(c.Events), c.HostRole, c.Heldout)
		}
	}
}

func TestRecordedCases(t *testing.T) {
	cases, err := ExternalCases(external.FS)
	if err != nil {
		t.Fatal(err)
	}
	count := map[simulate.Label]int{}
	for _, c := range cases {
		count[c.Label]++
		if !strings.HasPrefix(c.Name, recordedPrefix) || c.Heldout {
			t.Errorf("case %q, held out %v", c.Name, c.Heldout)
		}
		agents := 0
		for i := range c.Events {
			p := c.Events[i].Proc
			if c.Events[i].Sensor != simulate.SilexiSensor {
				t.Fatalf("%s: sensor %q", c.Name, c.Events[i].Sensor)
			}
			if c.Events[i].Kind == event.KindExec && len(p.Argv) > 1 && p.Argv[0] == "claude" && p.Argv[1] == "-p" {
				agents++
			}
		}
		if strings.HasPrefix(c.Name, recordedPrefix+"claude-") && agents != 1 {
			t.Errorf("%s holds %d agents", c.Name, agents)
		}
	}
	// Three attack recordings and one benign recording of eight agents each,
	// one ARTEX and two HexStrike recordings.
	if count[simulate.AttackAgent] != 27 || count[simulate.BenignAgent] != 8 || len(cases) != 35 {
		t.Errorf("cases by label: %v", count)
	}
}

func TestExternalCasesRejects(t *testing.T) {
	line := `{"time":"2026-06-01T09:00:00Z","kind":"exec","host":{},"proc":{"pid":1,"exe":"/bin/sh"}}`
	entry := func(s string) *fstest.MapFile { return &fstest.MapFile{Data: []byte(s)} }
	for name, fsys := range map[string]fstest.MapFS{
		"no manifest":     {},
		"broken manifest": {"manifest.json": entry(`[{`)},
		"no name":         {"manifest.json": entry(`[{"file":"a.jsonl","label":"benign"}]`), "a.jsonl": entry(line)},
		"unknown label":   {"manifest.json": entry(`[{"file":"a.jsonl","name":"a","label":"good"}]`), "a.jsonl": entry(line)},
		"missing file":    {"manifest.json": entry(`[{"file":"a.jsonl","name":"a","label":"benign"}]`)},
		"path outside":    {"manifest.json": entry(`[{"file":"../a.jsonl","name":"a","label":"benign"}]`)},
		"broken events":   {"manifest.json": entry(`[{"file":"a.jsonl","name":"a","label":"benign"}]`), "a.jsonl": entry(line + "\n{")},
		"nothing to split": {"manifest.json": entry(`[{"file":"a.jsonl","name":"a","label":"benign","split_at":"claude"}]`),
			"a.jsonl": entry(line)},
	} {
		if _, err := ExternalCases(fsys); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestSplitEndsOnCycles(t *testing.T) {
	in := events(3)
	for i := range in {
		in[i].Proc.PPID = uint32((i+1)%3 + 1) // 1 below 2 below 3 below 1
	}
	in[0].Proc.Exe = "/usr/bin/claude"
	split(in, "claude") // must return
	in[0].Proc.PPID = 0
	if parts := split(in, "claude"); len(parts) != 1 || len(parts[0]) != 3 {
		t.Errorf("%d parts", len(parts))
	}
}
