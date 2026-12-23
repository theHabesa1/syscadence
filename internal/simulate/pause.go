package simulate

import (
	"math"
	"time"
)

// tempo describes the pauses of whoever decides on the next command. Pauses are
// log-normal: many near the median and a long tail, as in the published
// recordings and as in every study of people at a prompt.
type tempo struct {
	median time.Duration
	sigma  float64
	// long is the chance of a pause that is several times longer: a model that
	// reasons first, or a person who reads the output or gets a coffee.
	long  float64
	times float64
}

// The medians come from recordings where there are any. silexi's runs give
// 3.1 s for Claude Code and 4.7 s for one ARTEX worker, with stub tools that
// return almost nothing to read. Real output takes longer to read, so each
// session draws its own median from a range that starts there.
var (
	claudeTempo    = tempo{median: 4 * time.Second, sigma: 0.55, long: 0.05, times: 4}
	workerTempo    = tempo{median: 5 * time.Second, sigma: 0.9, long: 0.05, times: 4}
	reasoningTempo = tempo{median: 11 * time.Second, sigma: 0.75, long: 0.1, times: 4}
	unevenTempo    = tempo{median: 48 * time.Second, sigma: 1.3, long: 0.12, times: 5}
	personTempo    = tempo{median: 14 * time.Second, sigma: 1.1, long: 0.12, times: 9}
)

// session returns the tempo of one session: models, prompts and people differ.
func (w tempo) session(t *trace) tempo {
	w.median = time.Duration(float64(w.median) * math.Exp(t.r.NormFloat64()*0.3))
	return w
}

func (t *trace) pause(w tempo) time.Duration {
	d := t.lognormal(w.median, w.sigma)
	if t.chance(w.long) {
		d = time.Duration(float64(d) * (1 + t.r.Float64()*w.times))
	}
	return max(d, 250*time.Millisecond)
}

// lognormal draws a duration around a median. sigma 0.3 is tight, 1 is wide.
func (t *trace) lognormal(median time.Duration, sigma float64) time.Duration {
	x := min(max(t.r.NormFloat64(), -3), 3)
	return time.Duration(float64(median) * math.Exp(x*sigma))
}
