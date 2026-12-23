package simulate

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/theHabesa1/syscadence/internal/event"
)

var testStart = time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)

func eachScenario(t *testing.T, fn func(t *testing.T, s Scenario, events []event.Event)) {
	t.Helper()
	for _, s := range Scenarios() {
		for _, seed := range []uint64{1, 2, 3, 4, 5, 6, 77, 9001, 9002} {
			t.Run(fmt.Sprintf("%s/%d", s.Name, seed), func(t *testing.T) {
				fn(t, s, s.Generate(Rand(seed), testStart))
			})
		}
	}
}

func TestScenarioList(t *testing.T) {
	seen := map[string]bool{}
	labels := map[Label]int{}
	for _, s := range Scenarios() {
		if seen[s.Name] || s.Name == "" || s.Description == "" {
			t.Errorf("scenario %q is unnamed, undescribed or listed twice", s.Name)
		}
		seen[s.Name] = true
		labels[s.Label]++
		if s.HostRole != RoleServer && s.HostRole != RoleWorkstation && s.HostRole != RoleCI {
			t.Errorf("%s: unknown host role %q", s.Name, s.HostRole)
		}
	}
	for _, l := range Labels() {
		if labels[l] == 0 {
			t.Errorf("no scenario has label %s", l)
		}
	}
}

func TestGenerateIsDeterministic(t *testing.T) {
	for _, s := range Scenarios() {
		a, b := s.Generate(Rand(5), testStart), s.Generate(Rand(5), testStart)
		if !reflect.DeepEqual(a, b) {
			t.Errorf("%s: two runs with one seed differ", s.Name)
		}
		if c := s.Generate(Rand(6), testStart); reflect.DeepEqual(a, c) {
			t.Errorf("%s: two seeds give the same trace", s.Name)
		}
	}
}

// life is what the consistency test remembers about a process.
type life struct {
	parent  uint32
	started time.Time
	exited  bool
}

// TestTracesAreConsistent checks what a kernel guarantees: events in time order,
// parents that exist, one start and at most one exit per process, and nothing
// after the exit.
func TestTracesAreConsistent(t *testing.T) {
	eachScenario(t, func(t *testing.T, s Scenario, events []event.Event) {
		if len(events) < 30 {
			t.Fatalf("only %d events", len(events))
		}
		procs := map[uint32]*life{}
		last := time.Time{}
		inline := events[0].Sensor != "ebpf" // Sysmon has no fork events
		for i := range events {
			e := &events[i]
			if err := e.Validate(); err != nil {
				t.Fatalf("event %d: %v", i, err)
			}
			if e.Time.Before(last) || e.Time.Before(testStart) {
				t.Fatalf("event %d goes back in time", i)
			}
			last = e.Time
			p := e.Proc
			known := procs[p.PID]
			switch {
			case e.Kind == event.KindFork || known == nil && e.Kind == event.KindExec && (inline || e.Time.Equal(testStart)):
				if known != nil {
					t.Fatalf("event %d: PID %d starts twice", i, p.PID)
				}
				if p.PPID != 0 && procs[p.PPID] == nil && p.Parent == nil {
					t.Fatalf("event %d: parent %d of %d is unknown", i, p.PPID, p.PID)
				}
				procs[p.PID] = &life{parent: p.PPID, started: p.Start}
			case known == nil:
				t.Fatalf("event %d: %s of PID %d, which never started", i, e.Kind, p.PID)
			case known.exited:
				t.Fatalf("event %d: %s of PID %d after its exit", i, e.Kind, p.PID)
			case !inline && !known.started.Equal(p.Start):
				t.Fatalf("event %d: PID %d changed its start time", i, p.PID)
			}
			if e.Kind == event.KindExit {
				procs[p.PID].exited = true
			}
			if e.Kind == event.KindExec && (len(p.Argv) == 0 || p.Exe == "" || p.Comm == "" || len(p.Comm) > 15 && !inline) {
				t.Fatalf("event %d: incomplete exec %+v", i, p)
			}
			if e.Signal != nil && procs[e.Signal.TargetPID] == nil {
				t.Fatalf("event %d: signal to unknown PID %d", i, e.Signal.TargetPID)
			}
		}
		// Everything that started during the trace and is not a service ends.
		open := 0
		for _, p := range procs {
			if !p.exited && !p.started.Before(testStart) {
				open++
			}
		}
		if open > 12 {
			t.Errorf("%d processes never end", open)
		}
	})
}

// TestTracesUseDocumentationAddresses keeps real systems and secrets out.
func TestTracesUseDocumentationAddresses(t *testing.T) {
	allowed := []netip.Prefix{
		netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
		netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("169.254.169.254/32"),
	}
	eachScenario(t, func(t *testing.T, s Scenario, events []event.Event) {
		for i := range events {
			if n := events[i].Net; n != nil {
				ip, err := netip.ParseAddr(n.DstIP)
				ok := false
				for _, p := range allowed {
					ok = ok || err == nil && p.Contains(ip)
				}
				if !ok {
					t.Fatalf("event %d connects to %q", i, n.DstIP)
				}
			}
			if p := events[i].Proc; p != nil {
				line := p.CommandLine()
				if strings.Contains(line, "AKIA") && !strings.Contains(line, "AKIAIOSFODNN7EXAMPLE") {
					t.Fatalf("event %d holds a key", i)
				}
			}
		}
	})
}

// TestDump prints one scenario for reading: SIM_DUMP=name go test -run TestDump -v
func TestDump(t *testing.T) {
	name := os.Getenv("SIM_DUMP")
	if name == "" {
		t.Skip("SIM_DUMP is not set")
	}
	if name == "all" {
		for _, s := range Scenarios() {
			ev := s.Generate(Rand(1), testStart)
			size := 0
			for _, e := range ev {
				b, _ := json.Marshal(e)
				size += len(b) + 1
			}
			kinds := map[event.Kind]int{}
			for _, e := range ev {
				kinds[e.Kind]++
			}
			fmt.Printf("%-26s %-15s %6d events %7d bytes %8s %v\n", s.Name, s.Label, len(ev), size, ev[len(ev)-1].Time.Sub(testStart).Round(time.Second), kinds)
		}
		return
	}
	for _, s := range Scenarios() {
		if s.Name != name {
			continue
		}
		for _, e := range s.Generate(Rand(1), testStart) {
			detail := ""
			switch {
			case e.Net != nil:
				detail = fmt.Sprintf("%s:%d %s", e.Net.DstIP, e.Net.DstPort, e.Net.Domain)
			case e.File != nil:
				detail = fmt.Sprintf("%s write=%v mode=%o", e.File.Path, e.File.Write, e.File.Mode)
			case e.Exit != nil:
				detail = fmt.Sprintf("code=%d sig=%d %s", e.Exit.Code, e.Exit.Signal, e.Proc.Comm)
			case e.Sweep != nil:
				detail = fmt.Sprintf("%s %d", e.Sweep.File, e.Sweep.Targets)
			case e.Kind == event.KindExec:
				line := strings.ReplaceAll(e.Proc.CommandLine(), "\n", "\\n")
				detail = fmt.Sprintf("%v uid=%d %.170s", e.Proc.Stdio, deref(e.Proc.UID), line)
			}
			fmt.Printf("%9.3f %-8s %d<%d %s\n", e.Time.Sub(testStart).Seconds(), e.Kind, e.Proc.PID, e.Proc.PPID, detail)
		}
	}
}

func deref(p *uint32) uint32 {
	if p == nil {
		return 0
	}
	return *p
}
