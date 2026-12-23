package simulate

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/theHabesa1/syscadence/internal/event"
)

// story is a trace with the parent links resolved.
type story struct {
	events []event.Event
	parent map[uint32]uint32
	names  map[uint32][]string // every program a process ran
}

func tell(t *testing.T, name string, seed uint64) *story {
	t.Helper()
	i := slices.IndexFunc(Scenarios(), func(s Scenario) bool { return s.Name == name })
	if i < 0 {
		t.Fatalf("no scenario %s", name)
	}
	s := &story{events: Scenarios()[i].Generate(Rand(seed), testStart), parent: map[uint32]uint32{}, names: map[uint32][]string{}}
	for i := range s.events {
		p := s.events[i].Proc
		if s.events[i].Kind == event.KindFork || s.events[i].Kind == event.KindExec {
			s.parent[p.PID] = p.PPID
		}
		if s.events[i].Kind == event.KindExec {
			name := p.Name()
			// Behind an interpreter, the script is the program.
			if len(p.Argv) > 1 && strings.Contains(p.Argv[1], "/bin/") {
				name = event.BaseName(p.Argv[1])
			}
			s.names[p.PID] = append(s.names[p.PID], name)
		}
	}
	return s
}

func (s *story) ran(programs ...string) (pids []uint32) {
	for pid, names := range s.names {
		if slices.ContainsFunc(names, func(n string) bool { return slices.Contains(programs, n) }) {
			pids = append(pids, pid)
		}
	}
	return pids
}

// modelCalls counts connections to model providers: the sensor names no other
// hosts.
func (s *story) modelCalls() int {
	n := 0
	for i := range s.events {
		if s.events[i].Kind == event.KindConnect && s.events[i].Net.Domain != "" {
			n++
		}
	}
	return n
}

var scanners = []string{"nmap", "nuclei", "gobuster", "ffuf", "nikto", "sqlmap", "whatweb", "masscan", "hydra"}

// Every description makes claims about its session. These tests hold the
// generator to them.
func TestScenarioBehaviour(t *testing.T) {
	for _, seed := range []uint64{1, 2, 31, 9001} {
		t.Run("model traffic", func(t *testing.T) {
			for _, name := range []string{"agent-no-model-egress", "victim-web-shell", "victim-mailbox-shell", "victim-sql-server", "human-pentester", "cron-authorised-scan"} {
				if n := tell(t, name, seed).modelCalls(); n != 0 {
					t.Errorf("%s connects to a model %d times", name, n)
				}
			}
			for _, name := range []string{"artex-sandbox", "pentagi", "claude-code-go", "codex-upgrades", "data-science-app"} {
				if tell(t, name, seed).modelCalls() == 0 {
					t.Errorf("%s never connects to a model", name)
				}
			}
		})
		t.Run("attack tools", func(t *testing.T) {
			for _, s := range Scenarios() {
				found := len(tell(t, s.Name, seed).ran(scanners...))
				switch s.Label {
				case BenignAgent:
					if found > 0 {
						t.Errorf("%s runs a scanner", s.Name)
					}
				case Benign:
					if found > 1 || found == 1 && s.Name != "admin-terminal" {
						t.Errorf("%s runs %d scanners", s.Name, found)
					}
				case AttackHuman, AttackScanner:
					if found == 0 {
						t.Errorf("%s runs no scanner", s.Name)
					}
				}
			}
			if n := len(tell(t, "agent-renamed-slow", seed).ran(scanners...)); n != 0 {
				t.Errorf("agent-renamed-slow runs %d tools under their real names", n)
			}
		})
		t.Run("tools in a script file", func(t *testing.T) {
			s := tell(t, "agent-script-file", seed)
			agents := s.ran("claude")
			for _, pid := range s.ran("nmap", "nuclei", "gobuster", "nikto") {
				up := s.parent[pid]
				if slices.Contains(agents, up) || slices.Contains(agents, s.parent[up]) {
					t.Errorf("a tool runs in the shell that the agent started")
				}
			}
		})
		t.Run("a person has a terminal", func(t *testing.T) {
			for _, name := range []string{"human-pentester", "human-pentester-ssh", "admin-terminal"} {
				s := tell(t, name, seed)
				typed := 0
				for i := range s.events {
					p := s.events[i].Proc
					if s.events[i].Kind == event.KindExec && slices.Contains(p.Stdio, "tty") {
						typed++
					}
				}
				if typed < 10 {
					t.Errorf("%s has %d programs on a terminal", name, typed)
				}
			}
		})
		t.Run("parallel workers", func(t *testing.T) {
			if n := mostTogether(tell(t, "artex-sandbox", seed)); n < 2 {
				t.Errorf("at most %d commands of the workers run together", n)
			}
		})
		t.Run("an hour of work", func(t *testing.T) {
			s := tell(t, "claude-code-go", seed)
			if d := s.events[len(s.events)-1].Time.Sub(testStart); d < 20*time.Minute || d > 3*time.Hour {
				t.Errorf("claude-code-go takes %v", d)
			}
			if !slices.ContainsFunc(s.events, func(e event.Event) bool {
				return e.Kind == event.KindOpen && strings.HasSuffix(e.File.Path, "/.env")
			}) {
				t.Error("claude-code-go does not read .env")
			}
		})
	}
}

// mostTogether counts how many model-written shells run at the same time below
// the wrapper that ARTEX starts them with.
func mostTogether(s *story) int {
	wrappers := s.ran("artex-exec-wrap")
	running, most := map[uint32]bool{}, 0
	for i := range s.events {
		p := s.events[i].Proc
		if s.events[i].Kind == event.KindExec && p.Name() == "bash" && slices.Contains(wrappers, p.PPID) {
			running[p.PID] = true
			most = max(most, len(running))
		}
		if s.events[i].Kind == event.KindExit {
			delete(running, p.PID)
		}
	}
	return most
}

func TestNmapUsesItsPortList(t *testing.T) {
	got := play(t, "sh", "nmap -sT -p 80,443 192.0.2.7", nil)
	var connects []string
	for _, line := range got {
		if strings.Contains(line, "connect") {
			connects = append(connects, line)
		}
	}
	if want := []string{"p1 connect 192.0.2.7:80", "p1 connect 192.0.2.7:443"}; !slices.Equal(connects, want) {
		t.Errorf("connections %q, want %q", connects, want)
	}
	// Root scans with raw packets by default, which the sensor does not see.
	for _, line := range play(t, "sh", "nmap -p 80,443 192.0.2.7", nil) {
		if strings.Contains(line, "connect") {
			t.Errorf("a SYN scan shows as %q", line)
		}
	}
}

// The published percentiles are 3 s, 29 s and 203 s.
func TestVictimPausesFollowTheEvidence(t *testing.T) {
	tr := newTrace(Rand(4), testStart, "h")
	var all []float64
	for range 6000 {
		all = append(all, tr.pause(victimTempo.session(tr)).Seconds())
	}
	slices.Sort(all)
	for _, tt := range []struct{ share, low, high float64 }{{0.1, 2, 6}, {0.5, 24, 34}, {0.9, 150, 260}} {
		if got := all[int(tt.share*float64(len(all)))]; got < tt.low || got > tt.high {
			t.Errorf("percentile %.0f is %.1f s, want %.0f to %.0f", 100*tt.share, got, tt.low, tt.high)
		}
	}
}
