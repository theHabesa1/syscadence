package score

import (
	"math"
	"math/rand"
	"testing"

	"github.com/theHabesa1/syscadence/internal/verdict"
)

func sig(axis verdict.Axis, w, s float64) verdict.Signal {
	return verdict.Signal{ID: "x", Axis: axis, Weight: w, Strength: s}
}

func TestCombine(t *testing.T) {
	a := verdict.AxisAgent
	v, n := Combine([]verdict.Signal{sig(a, 0.5, 1), sig(a, 0.5, 1), sig(verdict.AxisOffensive, 1, 1), sig(a, 0.9, 0)}, a)
	if math.Abs(v-0.75) > 1e-9 || n != 2 {
		t.Errorf("got %v from %d signals", v, n)
	}
	// Bounded, monotonic, and independent of order.
	r := rand.New(rand.NewSource(1))
	for i := 0; i < 500; i++ {
		var s []verdict.Signal
		prev := 0.0
		for j := 0; j < 8; j++ {
			s = append(s, sig(a, r.Float64()*1.5-0.2, r.Float64()*1.5-0.2))
			v, _ := Combine(s, a)
			if v < prev-1e-12 || v > 1 || v < 0 {
				t.Fatalf("combine went from %v to %v", prev, v)
			}
			prev = v
		}
		r.Shuffle(len(s), func(x, y int) { s[x], s[y] = s[y], s[x] })
		if v, _ := Combine(s, a); math.Abs(v-prev) > 1e-9 {
			t.Fatal("order matters")
		}
	}
	if v, n := Combine([]verdict.Signal{sig(a, math.NaN(), 1)}, a); v != 0 || n != 0 {
		t.Errorf("NaN gave %v", v)
	}
}

func TestDecide(t *testing.T) {
	a, o := verdict.AxisAgent, verdict.AxisOffensive
	agent := []verdict.Signal{sig(a, 0.5, 1), sig(a, 0.5, 1)}
	offence := []verdict.Signal{sig(o, 0.5, 1), sig(o, 0.5, 1)}
	both := append(append([]verdict.Signal{}, agent...), offence...)
	for _, c := range []struct {
		name  string
		in    []verdict.Signal
		role  string
		class verdict.Class
		sev   verdict.Severity
	}{
		{"nothing", nil, "", "", ""},
		{"agent", agent, "workstation", verdict.AgentActive, verdict.Informational},
		{"agent on a server", agent, "server", verdict.AgentActive, verdict.Medium},
		{"offence", offence, "", verdict.OffensiveActivity, verdict.Medium},
		{"both", both, "", verdict.AgenticAttack, verdict.High},
		{"one strong offensive signal is not enough", append([]verdict.Signal{sig(o, 0.9, 1)}, agent...), "", verdict.AgentActive, verdict.Informational},
		{"several independent observations in one signal", append([]verdict.Signal{{ID: "x", Axis: o, Weight: 0.9, Strength: 1, Sources: 4}}, agent...), "", verdict.AgenticAttack, verdict.High},
		{"one strong agent signal is not enough", append([]verdict.Signal{sig(a, 0.9, 1)}, offence...), "", verdict.OffensiveActivity, verdict.Medium},
		{"very strong", append([]verdict.Signal{sig(a, 0.9, 1), sig(o, 0.9, 1)}, both...), "", verdict.AgenticAttack, verdict.Critical},
	} {
		d := Decide(c.in, DefaultPolicy(), c.role)
		if d.Class != c.class || d.Severity != c.sev {
			t.Errorf("%s: got %q %q", c.name, d.Class, d.Severity)
		}
	}
}

func TestRampAndPercent(t *testing.T) {
	for _, c := range []struct{ x, lo, hi, want float64 }{{0, 1, 3, 0}, {2, 1, 3, 0.5}, {9, 1, 3, 1}, {2, 2, 2, 1}, {1, 2, 2, 0}} {
		if got := Ramp(c.x, c.lo, c.hi); got != c.want {
			t.Errorf("Ramp(%v, %v, %v) = %v", c.x, c.lo, c.hi, got)
		}
	}
	if Percent(1.7) != 100 || Percent(-1) != 0 || Percent(0.555) != 56 {
		t.Error("Percent")
	}
}
