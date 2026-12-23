package config

import (
	"strings"
	"testing"
	"time"
)

const good = `
host_role: server
sources:
  - {type: ebpf}
  - {type: falco, file: /var/log/falco.json}
engine:
  window: 30m
  ignore:
    - {reason: "authorised test 12", host: lab-1, until: 2027-01-31T00:00:00Z}
sinks:
  - {type: jsonl}
status: {interval: 1m}
`

func TestParse(t *testing.T) {
	c, err := Parse([]byte(good))
	if err != nil {
		t.Fatal(err)
	}
	if c.Engine.HostRole != "server" || c.Engine.Window != 30*time.Minute || len(c.Sources) != 2 || c.Status.Interval != time.Minute {
		t.Errorf("%+v", c)
	}
	// What the file leaves out keeps its default.
	if c.Engine.Policy.AgentThreshold == 0 || c.Engine.MaxSessions == 0 || !c.Feeds.ThreatDefence {
		t.Error("defaults were lost")
	}
	if len(c.Engine.Ignore) != 1 || c.Engine.Ignore[0].Until.Year() != 2027 {
		t.Errorf("ignore = %+v", c.Engine.Ignore)
	}
}

func TestMistakesAreRefused(t *testing.T) {
	for name, c := range map[string]struct{ from, to, want string }{
		"misspelt key":     {"host_role:", "hostrole:", "hostrole"},
		"unknown source":   {"type: falco", "type: falcon", "falcon"},
		"no file":          {", file: /var/log/falco.json", "", "needs a file"},
		"file for ebpf":    {"{type: ebpf}", "{type: ebpf, file: x}", "does not read a file"},
		"bad role":         {"host_role: server", "host_role: fridge", "fridge"},
		"no sink":          {"sinks:\n  - {type: jsonl}", "sinks: []", "sinks"},
		"no source":        {"  - {type: ebpf}\n  - {type: falco, file: /var/log/falco.json}", "  []", "sources"},
		"short status":     {"interval: 1m", "interval: 1ms", "status.interval"},
		"ignore no reason": {`reason: "authorised test 12", `, "", "reason"},
	} {
		if !strings.Contains(good, c.from) {
			t.Fatalf("%s: test is out of date", name)
		}
		_, err := Parse([]byte(strings.Replace(good, c.from, c.to, 1)))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	two := strings.Replace(good, "- {type: ebpf}", "- {type: native, file: \"-\"}\n  - {type: auditd, file: \"-\"}", 1)
	if _, err := Parse([]byte(two)); err == nil {
		t.Error("two readers of standard input accepted")
	}
	if _, err := Parse(nil); err == nil {
		t.Error("an empty file is accepted")
	}
}
