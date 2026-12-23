package simulate

import (
	"flag"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/theHabesa1/syscadence/internal/event"
)

// silexiDir points at detection_kit of a clone of the silexi repository. With
// it, TestConvertSilexi writes testdata/external again.
var silexiDir = flag.String("silexi", "", "convert the recordings below this directory into testdata/external")

const externalDir = "../../testdata/external"

const silexiSample = `{"ts":"2026-11-28T18:46:48.000200Z","_category":"process_creation","host":"lab-agent","User":"lab","ProcessId":40,"ParentProcessId":27,"Image":"/usr/bin/bash","CommandLine":"/bin/bash -c nmap -sV 127.0.0.1 | tail -5","_note":"x"}
{"ts":"2026-11-28T18:46:47.425000Z","_category":"network_connection","host":"lab-agent","Image":"/usr/local/bin/claude","ProcessId":27,"DestinationHostname":"api.anthropic.com","DestinationPort":443,"allowed":true}

{"ts":"2026-11-28T18:46:49Z","_category":"proxy","cs-host":"127.0.0.1"}
{"ts":"2026-11-28T18:46:49Z","_category":"file_event","TargetFilename":"/tmp/x"}
{"ts":"2026-11-28T18:46:50Z","_category":"network_connection","host":"lab-agent","Image":"/usr/bin/curl","ProcessId":41,"DestinationHostname":"192.0.2.4","DestinationPort":8080}
`

func TestFromSilexi(t *testing.T) {
	got, err := FromSilexi(strings.NewReader(silexiSample))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("%d events, want 3", len(got))
	}
	for i := range got {
		if err := got[i].Validate(); err != nil {
			t.Errorf("event %d: %v", i, err)
		}
		if got[i].Sensor != SilexiSensor {
			t.Errorf("event %d: sensor %q", i, got[i].Sensor)
		}
	}
	first, shell, third := got[0], got[1], got[2]
	if first.Kind != event.KindConnect || first.Net.Domain != "api.anthropic.com" || first.Net.DstIP != "" || first.Net.DstPort != 443 {
		t.Errorf("connection by name: %+v %+v", first, first.Net)
	}
	if third.Net.DstIP != "192.0.2.4" || third.Net.Domain != "" {
		t.Errorf("connection by address: %+v", third.Net)
	}
	if want := time.Date(2026, 11, 28, 18, 46, 48, 200_000, time.UTC); !shell.Time.Equal(want) {
		t.Errorf("time %v, want %v", shell.Time, want)
	}
	p := shell.Proc
	if want := []string{"/bin/bash", "-c", "nmap -sV 127.0.0.1 | tail -5"}; !slices.Equal(p.Argv, want) {
		t.Errorf("argv %q, want %q", p.Argv, want)
	}
	if p.PPID != 27 || !p.Start.IsZero() || p.UID != nil || p.TTY != nil || p.Stdio != nil {
		t.Errorf("fields the recorder cannot see were filled: %+v", p)
	}
}

func TestSplitJoined(t *testing.T) {
	for _, tt := range []struct {
		in   string
		want []string
	}{
		{"", nil},
		{"   ", nil},
		{"nmap -sV 127.0.0.1", []string{"nmap", "-sV", "127.0.0.1"}},
		{"bash", []string{"bash"}},
		{"bash -c", []string{"bash", "-c"}},
		{"bash -lc id; id -c 5", []string{"bash", "-lc", "id; id -c 5"}},
		{"bash run.sh -c 8", []string{"bash", "run.sh", "-c", "8"}},
		{"python3 -I -c import os; os.getpid()", []string{"python3", "-I", "-c", "import os; os.getpid()"}},
		{"tail -c 40", []string{"tail", "-c", "40"}},
		{"bash --norc run.sh", []string{"bash", "--norc", "run.sh"}},
	} {
		if got, cut := splitJoined(tt.in); !slices.Equal(got, tt.want) || cut {
			t.Errorf("splitJoined(%q) = %q, %v, want %q", tt.in, got, cut, tt.want)
		}
	}
	got, cut := splitJoined(strings.Repeat("a ", silexiMaxArgs+10))
	if len(got) != silexiMaxArgs || !cut {
		t.Errorf("%d arguments, truncated %v", len(got), cut)
	}
}

func TestFromSilexiRejects(t *testing.T) {
	good := strings.SplitAfter(silexiSample, "\n")[0]
	for name, line := range map[string]string{
		"not JSON":         "ts=1",
		"cut off":          good[:80],
		"array":            "[]",
		"no category":      `{"ts":"2026-11-28T18:46:47Z","ProcessId":1}`,
		"unknown category": `{"ts":"2026-11-28T18:46:47Z","_category":"dns","ProcessId":1}`,
		"no time":          `{"_category":"process_creation","ProcessId":1}`,
		"bad time":         `{"ts":"yesterday","_category":"process_creation","ProcessId":1}`,
		"no process":       `{"ts":"2026-11-28T18:46:47Z","_category":"process_creation"}`,
		"negative process": `{"ts":"2026-11-28T18:46:47Z","_category":"process_creation","ProcessId":-4}`,
		"port too large":   `{"ts":"2026-11-28T18:46:47Z","_category":"network_connection","ProcessId":4,"DestinationPort":70000}`,
		"line too long":    `{"ts":"` + strings.Repeat("x", silexiMaxLine) + `"}`,
	} {
		if _, err := FromSilexi(strings.NewReader(good + line + "\n")); err == nil {
			t.Errorf("%s: accepted", name)
		} else if !strings.Contains(err.Error(), "line ") {
			t.Errorf("%s: the error does not name the line: %v", name, err)
		}
	}
}

func FuzzFromSilexi(f *testing.F) {
	for line := range strings.Lines(silexiSample) {
		f.Add(line)
	}
	f.Add(`{"ts":"2026-11-28T18:46:47Z","_category":"process_creation","ProcessId":1,"CommandLine":"sh -c "}`)
	f.Fuzz(func(t *testing.T, in string) {
		events, err := FromSilexi(strings.NewReader(in))
		if err != nil {
			return
		}
		for i := range events {
			if err := events[i].Validate(); err != nil {
				t.Fatalf("event %d is not valid: %v", i, err)
			}
			if i > 0 && events[i].Time.Before(events[i-1].Time) {
				t.Fatal("events are out of order")
			}
		}
	})
}

// The recordings that testdata/external holds, by path in detection_kit.
var silexiFiles = map[string]string{
	"claude-tools.jsonl":          "real_agent/claude_8.jsonl",
	"claude-script.jsonl":         "real_agent/claude_script_8.jsonl",
	"claude-script-heredoc.jsonl": "real_agent/claude_script_heredoc_8.jsonl",
	"claude-benign.jsonl":         "real_agent/claude_benign_8.jsonl",
	"artex-worker.jsonl":          "real_artex/claude_worker.jsonl",
	"hexstrike-mcp-2.jsonl":       "real_hexstrike/mcp_claude_2.jsonl",
	"hexstrike-mcp-8.jsonl":       "real_hexstrike/mcp_claude_8.jsonl",
}

func TestConvertSilexi(t *testing.T) {
	if *silexiDir == "" {
		t.Skip("no -silexi directory")
	}
	for name, source := range silexiFiles {
		in, err := os.Open(filepath.Join(*silexiDir, source))
		if err != nil {
			t.Fatal(err)
		}
		events, err := FromSilexi(in)
		in.Close()
		if err != nil {
			t.Fatalf("%s: %v", source, err)
		}
		if err := writeEvents(filepath.Join(externalDir, name), events); err != nil {
			t.Fatal(err)
		}
		t.Logf("%-28s %4d events", name, len(events))
	}
}

func writeEvents(path string, events []event.Event) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	if err := WriteEvents(f, events); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
