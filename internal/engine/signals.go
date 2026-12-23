package engine

import (
	"cmp"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/theHabesa1/syscadence/internal/redact"
	"github.com/theHabesa1/syscadence/internal/score"
	"github.com/theHabesa1/syscadence/internal/shellscan"
	"github.com/theHabesa1/syscadence/internal/verdict"
)

// Weights and techniques of every signal. docs/design.md explains each one.
type spec struct {
	axis   verdict.Axis
	weight float64
	attack []string
}

var specs = map[string]spec{
	"agent.inline_shells":  {verdict.AxisAgent, 0.35, []string{"T1059"}},
	"agent.exec_chain":     {verdict.AxisAgent, 0.30, []string{"T1059"}},
	"agent.think_gaps":     {verdict.AxisAgent, 0.30, nil},
	"agent.captured_stdio": {verdict.AxisAgent, 0.15, []string{"T1059"}},
	"agent.bounded":        {verdict.AxisAgent, 0.15, nil},
	"agent.retry_mutation": {verdict.AxisAgent, 0.30, nil},
	"agent.output_shaping": {verdict.AxisAgent, 0.20, nil},
	"agent.llm_egress":     {verdict.AxisAgent, 0.45, []string{"T1071.001"}},
	"agent.proc_sweep":     {verdict.AxisAgent, 0.35, []string{"T1057"}},
	"agent.oom_tag":        {verdict.AxisAgent, 0.45, nil},
	"agent.sandbox_exec":   {verdict.AxisAgent, 0.30, nil},
	"agent.injected_exec":  {verdict.AxisAgent, 0.25, []string{"T1609"}},
	"agent.known_client":   {verdict.AxisAgent, 0.40, nil},

	"offense.tool_fanout":        {verdict.AxisOffensive, 0.60, []string{"T1046", "T1595"}},
	"offense.tool_inventory":     {verdict.AxisOffensive, 0.45, []string{"T1518"}},
	"offense.secret_sweep":       {verdict.AxisOffensive, 0.55, []string{"T1552.001", "T1003.008"}},
	"offense.service_shell":      {verdict.AxisOffensive, 0.55, []string{"T1190", "T1505.003"}},
	"offense.socket_shell":       {verdict.AxisOffensive, 0.60, []string{"T1059.004", "T1071"}},
	"offense.target_fanout":      {verdict.AxisOffensive, 0.40, []string{"T1046", "T1018"}},
	"offense.metadata_access":    {verdict.AxisOffensive, 0.35, []string{"T1552.005"}},
	"offense.capture_files":      {verdict.AxisOffensive, 0.40, []string{"T1074.001"}},
	"offense.mailbox_shell":      {verdict.AxisOffensive, 0.55, []string{"T1059.004", "T1070.004"}},
	"offense.setuid_shell":       {verdict.AxisOffensive, 0.60, []string{"T1548.001"}},
	"offense.remote_retry":       {verdict.AxisOffensive, 0.25, []string{"T1595.002"}},
	"offense.framework_artifact": {verdict.AxisOffensive, 0.45, []string{"T1588.002"}},
}

// measurer collects signals. Their evidence is raw until clean has run on it.
type measurer struct{ out []verdict.Signal }

// pairMark joins two commands in one piece of evidence, so that both can be
// shortened on their own.
const pairMark = "\x00"

// clean redacts and shortens evidence. Every string of a verdict that comes from
// a host passes through here, exactly when the verdict is built: redaction is far
// too expensive to run on each measurement.
func clean(signals []verdict.Signal) {
	for i := range signals {
		ev := slices.Clone(signals[i].Evidence)
		for j, s := range ev {
			if a, b, pair := strings.Cut(s, pairMark); pair {
				ev[j] = redact.Evidence(a, 110) + "  ->  " + redact.Evidence(b, 110)
			} else {
				ev[j] = redact.Evidence(s, 240)
			}
		}
		signals[i].Evidence = ev
	}
}

func (m *measurer) add(id string, strength float64, summary string, evidence ...string) {
	if strength <= 0.02 {
		return
	}
	sp := specs[id]
	if len(evidence) > 5 {
		evidence = evidence[:5]
	}
	m.out = append(m.out, verdict.Signal{
		ID: id, Axis: sp.axis, Weight: sp.weight, Strength: math.Round(math.Min(strength, 1)*100) / 100,
		Summary: summary, Evidence: evidence, Attack: sp.attack,
	})
}

// samples returns up to n evidence texts, most recent first.
func (t *tally) samples(n int) []string {
	all := make([]stamp, 0, len(t.seen))
	for _, s := range t.seen {
		all = append(all, s)
	}
	slices.SortFunc(all, func(a, b stamp) int {
		return cmp.Or(b.at.Compare(a.at), cmp.Compare(a.text, b.text))
	})
	var out []string
	for _, s := range all {
		if len(out) == n {
			break
		}
		if !slices.Contains(out, s.text) {
			out = append(out, s.text)
		}
	}
	return out
}

func (t *tally) keys() []string {
	k := make([]string, 0, len(t.seen))
	for s := range t.seen {
		k = append(k, s)
	}
	slices.Sort(k)
	return k
}

// stream is the sequence of commands of one controller (and, for containers
// with several workers, one working directory).
type stream struct {
	cmds []*command
}

type streamKey struct {
	ctl *node
	tag string
}

func (e *Engine) measure(h *host, s *session, now time.Time) ([]verdict.Signal, verdict.Metrics) {
	var m measurer
	mt := verdict.Metrics{Commands: len(s.commands)}

	streams := map[streamKey]*stream{}
	norms := map[string]bool{}
	for _, c := range s.commands {
		norms[c.norm] = true
		if c.failed {
			mt.Failed++
		}
		k := streamKey{c.controller, c.stream}
		if streams[k] == nil {
			streams[k] = &stream{}
		}
		streams[k].cmds = append(streams[k].cmds, c)
	}
	mt.DistinctCommands = len(norms)

	e.agentShape(&m, &mt, s, streams)
	e.agentMechanics(&m, h, s, now)
	e.offensive(&m, &mt, s)

	slices.SortStableFunc(m.out, func(a, b verdict.Signal) int { return cmp.Compare(a.ID, b.ID) })
	return m.out, mt
}

// shapeStats describes one stream of decisions.
type shapeStats struct {
	n        int     // decisions
	distinct float64 // share of different texts
	shapes   int     // different program sequences
	paced    float64 // share of commands that began after an idle moment
	gaps     []time.Duration
}

func describeStream(cmds []*command) shapeStats {
	st := shapeStats{}
	norms, shapes := map[string]bool{}, map[string]bool{}
	var busyUntil time.Time
	paced, starts := 0, 0
	ordered := slices.Clone(cmds)
	slices.SortStableFunc(ordered, func(a, b *command) int { return a.start.Compare(b.start) })
	for _, c := range ordered {
		if !c.decision {
			continue
		}
		st.n++
		norms[c.norm] = true
		shapes[c.shape] = true
		if !busyUntil.IsZero() {
			starts++
			if gap := c.start.Sub(busyUntil); gap >= 800*time.Millisecond {
				paced++
				st.gaps = append(st.gaps, gap)
			}
		}
		end := c.start
		if c.done && c.end.After(end) {
			end = c.end
		}
		if end.After(busyUntil) {
			busyUntil = end
		}
	}
	st.shapes = len(shapes)
	if st.n > 0 {
		st.distinct = float64(len(norms)) / float64(st.n)
	}
	if starts > 0 {
		st.paced = float64(paced) / float64(starts)
	}
	return st
}

// thinkGaps picks the pauses a model could have caused and says how much the
// stream looks like "act, think, act". A fixed interval, as from a scheduler,
// scores nothing.
func (st shapeStats) thinkStrength() (strength float64, think []time.Duration) {
	for _, g := range st.gaps {
		if g <= 3*time.Minute {
			think = append(think, g)
		}
	}
	if len(think) < 4 {
		return 0, think
	}
	mean, variance := 0.0, 0.0
	for _, g := range think {
		mean += g.Seconds()
	}
	mean /= float64(len(think))
	for _, g := range think {
		variance += (g.Seconds() - mean) * (g.Seconds() - mean)
	}
	cv := math.Sqrt(variance/float64(len(think))) / mean
	return score.Ramp(float64(len(think)), 3, 14) *
		score.Ramp(st.paced, 0.3, 0.75) *
		score.Ramp(cv, 0.05, 0.25) *
		score.Ramp(st.distinct, 0.3, 0.7), think
}

var (
	reShaping = regexp.MustCompile(`2>&1\s*\|\s*(head|tail)\b|\|\s*(head|tail)\s+-(n\s*|c\s*)?\d+`)
	reBanner  = regexp.MustCompile(`(?i)\b(echo|printf|write-output|write-host)\s+(-e\s+)?["']?(={2,}|-{3,}|#{3,}|\*{3,}|\[\+\])|\becho\s+["']?[a-z_ ]*(exit|rc|code|status|done|end)[a-z_]*\s*[:=]?\s*\$\?`)
)

// agentShape scores what the commands look like: many, fresh, different, paced
// by something that thinks.
func (e *Engine) agentShape(m *measurer, mt *verdict.Metrics, s *session, streams map[streamKey]*stream) {
	var (
		bestShells, bestThink float64
		best                  shapeStats
		think                 []time.Duration
		injected              = map[string]bool{}
		captured, known       int
		shaped, bounded       int
		shapedEv, boundedEv   []string
		mutations, remote     int
		mutationEv, remoteEv  []string
		sampleCmds            []string
	)
	for _, st := range streams {
		d := describeStream(st.cmds)
		// Text variety separates decisions from templates; pacing separates a
		// model from a build system, but only scales the result, so that an
		// agent hidden by parallel work still counts for something.
		v := score.Ramp(float64(d.n), 4, 18) * score.Ramp(d.distinct, 0.35, 0.75) *
			score.Ramp(float64(d.shapes), 2, 8) * (0.35 + 0.65*d.paced)
		if v > bestShells {
			bestShells, best = v, d
			sampleCmds = lastTexts(st.cmds, 3)
		}
		if ts, gaps := d.thinkStrength(); ts > bestThink {
			bestThink, think = ts, gaps
		}
		mu, muRemote, ev, evRemote := retries(st.cmds)
		mutations += mu
		remote += muRemote
		mutationEv = append(mutationEv, ev...)
		remoteEv = append(remoteEv, evRemote...)

		for _, c := range st.cmds {
			if !c.decision {
				continue
			}
			if c.injected {
				injected[c.norm] = true
			}
			if len(c.stdio) >= 3 && c.stdio[1] != "" {
				known++
				if isCaptured(c.stdio[1]) && (c.tty == nil || !*c.tty) {
					captured++
				}
			}
			if c.shaped {
				shaped++
				shapedEv = append(shapedEv, c.text)
			}
			if c.bounded || c.timedOut {
				bounded++
				boundedEv = append(boundedEv, c.text)
			}
		}
	}

	m.add("agent.inline_shells", bestShells, fmt.Sprintf(
		"One controller issued %d shell commands, %.0f%% of them with a text not seen before, in %d different shapes.",
		best.n, best.distinct*100, best.shapes), sampleCmds...)
	if len(think) > 0 {
		slices.Sort(think)
		mt.ThinkGaps = len(think)
		mt.ThinkGapP50Ms = think[len(think)/2].Milliseconds()
		mt.ThinkGapP90Ms = think[len(think)*9/10].Milliseconds()
	}
	m.add("agent.think_gaps", bestThink, fmt.Sprintf(
		"%d pauses between commands fit a model thinking (median %.1f s).", len(think), float64(mt.ThinkGapP50Ms)/1000))
	if known > 0 {
		share := float64(captured) / float64(known)
		m.add("agent.captured_stdio", share*score.Ramp(float64(captured), 2, 8), fmt.Sprintf(
			"%d of %d shells wrote to a pipe, socket or file with no terminal.", captured, known))
	}
	m.add("agent.bounded", score.Ramp(float64(bounded), 0, 4), fmt.Sprintf("%d commands ran under a time limit.", bounded), boundedEv...)
	m.add("agent.output_shaping", score.Ramp(float64(shaped), 0, 6), fmt.Sprintf(
		"%d commands trimmed or labelled their own output for a reader that is not a person.", shaped), shapedEv...)
	mt.RetryMutations = mutations
	m.add("agent.retry_mutation", score.Ramp(float64(mutations), 0, 5), fmt.Sprintf(
		"%d times a failed command was tried again with a small change.", mutations), mutationEv...)
	m.add("agent.injected_exec", score.Ramp(float64(len(injected)), 3, 15), fmt.Sprintf(
		"%d different commands were injected into one container from outside.", len(injected)))
	m.add("offense.remote_retry", score.Ramp(float64(remote), 0, 4), fmt.Sprintf(
		"%d retries with a change were aimed at the same remote target.", remote), remoteEv...)
}

func isCaptured(kind string) bool { return kind == "pipe" || kind == "socket" || kind == "file" }

func lastTexts(cmds []*command, n int) []string {
	var out []string
	for i := len(cmds) - 1; i >= 0 && len(out) < n; i-- {
		out = append(out, cmds[i].text)
	}
	return out
}

// retries counts commands that follow a failure and repeat it with a small
// change. Automation repeats the same text; people and builds move on.
func retries(cmds []*command) (all, remote int, ev, evRemote []string) {
	for i, c := range cmds {
		if !c.failed || c.shape == "" {
			continue
		}
		for _, next := range cmds[i+1 : min(i+4, len(cmds))] {
			if c.done && next.start.Before(c.end) {
				continue // ran in parallel, so it cannot be a reaction
			}
			if next.start.Sub(c.end) > 5*time.Minute {
				break
			}
			if next.text == c.text || mainProg(next) != mainProg(c) {
				continue
			}
			if sim := shellscan.Similarity(c.text, next.text); sim >= 0.4 {
				pair := c.text + pairMark + next.text
				// People at a terminal correct their commands too.
				if next.tty == nil || !*next.tty {
					all++
					ev = append(ev, pair)
				}
				if c.target != "" && c.target == next.target {
					remote++
					evRemote = append(evRemote, pair)
				}
				break
			}
		}
	}
	return all, remote, ev, evRemote
}

// mainProg is the first program that does something: launchers, cd and
// assignments are skipped.
func mainProg(c *command) string {
	for _, x := range c.cmds {
		switch x.Prog {
		case "cd", "sudo", "timeout", "env", "nohup", "nice", "setsid", "export", "set", "echo", "sleep", "stdbuf", "proxychains", "proxychains4", "[", "test", "mkdir":
			continue
		}
		return x.Prog
	}
	return c.shape
}

// agentMechanics scores the housekeeping that agent frameworks need and people
// do not: wrappers, tags, sweeps, sandboxes, and the model itself.
func (e *Engine) agentMechanics(m *measurer, h *host, s *session, now time.Time) {
	m.add("agent.exec_chain", score.Ramp(float64(s.chains.len()), 0, 5), fmt.Sprintf(
		"%d processes replaced themselves with a shell and passed the same command on.", s.chains.len()), s.chains.samples(3)...)
	m.add("agent.oom_tag", score.Ramp(float64(s.oomTags.len()), 0, 3), fmt.Sprintf(
		"%d shells raised their own oom_score_adj by one before running the real command.", s.oomTags.len()), s.oomTags.samples(3)...)
	m.add("agent.sandbox_exec", score.Ramp(float64(s.sandboxes.len()), 0, 6), fmt.Sprintf(
		"%d times a process locked itself in with Landlock and then became a shell.", s.sandboxes.len()), s.sandboxes.samples(3)...)
	m.add("agent.proc_sweep", score.Ramp(float64(s.sweeps.len()), 0, 2), fmt.Sprintf(
		"%d times one process searched /proc across all processes and then killed some.", s.sweeps.len()), s.sweeps.samples(3)...)
	if s.clients.len() > 0 {
		m.add("agent.known_client", 1, "A known coding agent is in the process tree: "+strings.Join(s.clients.keys(), ", ")+".", s.clients.samples(3)...)
	}
	switch {
	case s.llm.len() > 0:
		m.add("agent.llm_egress", 1, "The session talks to a model API: "+strings.Join(first(s.llm.keys(), 3), ", ")+".", s.llm.samples(3)...)
	case s.llmLocal.len() > 0:
		m.add("agent.llm_egress", 0.45, "The session talks to a port that local model servers use.", s.llmLocal.samples(1)...)
	case s.isCtr && recent(h.llm, now, e.cfg.Window):
		// The model call and the shell often live in different containers of
		// one stack. This is much weaker than a direct link.
		m.add("agent.llm_egress", 0.35, "Another process on this host talks to a model API while commands are injected into the container.")
	}
}

// recon holds everyday programs that an intruder runs first. They say nothing
// alone; under a web server they do.
var recon = map[string]bool{
	"id": true, "whoami": true, "uname": true, "hostname": true, "ifconfig": true, "ip": true, "ss": true,
	"netstat": true, "ps": true, "env": true, "printenv": true, "find": true, "cat": true, "getent": true,
	"lsb_release": true, "systeminfo": true, "net": true, "nltest": true, "ipconfig": true, "tasklist": true,
	"arp": true, "route": true, "mount": true, "df": true, "crontab": true, "sudo": true, "getcap": true,
	"quser": true, "wmic": true, "dir": true, "type": true, "get-process": true, "get-service": true,
}

func (e *Engine) offensive(m *measurer, mt *verdict.Metrics, s *session) {
	classes := map[string]bool{}
	mt.Tools = s.tools.keys()
	for _, t := range mt.Tools {
		classes[e.cat.ToolClass(t)] = true
	}
	for c := range classes {
		mt.ToolClasses = append(mt.ToolClasses, c)
	}
	slices.Sort(mt.ToolClasses)
	if len(mt.Tools) > 40 {
		mt.Tools = mt.Tools[:40]
	}
	if n := len(classes); n > 0 {
		strength := []float64{0, 0.2, 0.55, 0.85, 1}[min(n, 4)]
		if tools := s.tools.len(); n == 1 && tools >= 3 {
			strength = 0.4
		}
		m.add("offense.tool_fanout", strength, fmt.Sprintf(
			"%d offensive tools from %d classes ran in one process tree: %s.", s.tools.len(), n, strings.Join(first(mt.Tools, 8), ", ")),
			s.tools.samples(4)...)
		// Three classes are three separate decisions to attack. With two, a second
		// kind of evidence is still needed.
		if n >= 3 {
			m.out[len(m.out)-1].Sources = n
		}
	}
	m.add("offense.tool_inventory", score.Ramp(float64(s.lookups.len()), 3, 14), fmt.Sprintf(
		"The session looked for %d offensive tools.", s.lookups.len()), s.lookups.samples(2)...)

	kinds := map[string]bool{}
	for k := range s.secrets.seen {
		kind, _, _ := strings.Cut(k, " ")
		kinds[kind] = true
	}
	for k := range kinds {
		mt.SecretKinds = append(mt.SecretKinds, k)
	}
	slices.Sort(mt.SecretKinds)
	if n := len(kinds); n > 0 {
		m.add("offense.secret_sweep", []float64{0, 0.12, 0.45, 0.8, 1}[min(n, 4)], fmt.Sprintf(
			"The session read %d kinds of secret file: %s.", n, strings.Join(mt.SecretKinds, ", ")), s.secrets.samples(5)...)
	}

	if n := s.services.len(); n > 0 {
		found := map[string]bool{}
		for shape := range s.services.seen {
			for _, p := range strings.Fields(shape) {
				if recon[p] {
					found[p] = true
				}
			}
		}
		strength := math.Max(score.Ramp(float64(n), 1, 9), score.Ramp(float64(len(found)), 1, 5))
		if !s.strictService {
			strength *= 0.6 // an application runtime starts shells for more reasons
		}
		m.add("offense.service_shell", strength, fmt.Sprintf(
			"A network service started shells with %d different command shapes, including %d discovery programs.", n, len(found)),
			s.services.samples(4)...)
	}
	if s.sockShell.len() > 0 {
		strength := 0.4
		if _, ok := s.sockShell.seen["connected"]; ok {
			strength = 1
		}
		m.add("offense.socket_shell", strength, "An interactive shell has a socket as its input and output.", s.sockShell.samples(2)...)
	}

	ips, ports := map[string]bool{}, map[string]int{}
	for k := range s.targets.seen {
		ip, _, _ := strings.Cut(k, " ")
		ips[ip] = true
		ports[ip]++
	}
	widest := 0
	for _, n := range ports {
		widest = max(widest, n)
	}
	mt.Destinations = len(ips)
	mt.LLMEndpoints = first(s.llm.keys(), 5)
	m.add("offense.target_fanout", math.Max(score.Ramp(float64(len(ips)), 10, 50), score.Ramp(float64(widest), 12, 80)),
		fmt.Sprintf("The session contacted %d addresses and up to %d ports on one of them.", len(ips), widest))

	if _, ok := s.metadata.seen["tool"]; ok {
		m.add("offense.metadata_access", 1, "A command queried the cloud instance metadata service.", s.metadata.samples(2)...)
	} else if s.metadata.len() > 0 {
		m.add("offense.metadata_access", 0.15, "A program of the session used the cloud metadata service.", s.metadata.samples(1)...)
	}
	m.add("offense.capture_files", score.Ramp(float64(s.captures.len()), 1, 9), fmt.Sprintf(
		"%d output files with random or numbered names were written to shared directories.", s.captures.len()), s.captures.samples(4)...)
	m.add("offense.mailbox_shell", score.Ramp(float64(s.mailbox.len()), 1, 4), fmt.Sprintf(
		"A loop ran and then removed %d script files from a drop directory.", s.mailbox.len()), s.mailbox.samples(3)...)
	if s.setuid.len() > 0 {
		m.add("offense.setuid_shell", 1, "A setuid program was created in a user-writable place, or a shell ran with another user's rights.", s.setuid.samples(3)...)
	}
	if s.framework != nil {
		strength := map[string]float64{"high": 1, "medium": 0.6, "low": 0.3}[s.framework.Confidence]
		m.add("offense.framework_artifact", strength, "An artefact of "+s.framework.Name+" was seen.", s.framework.Evidence)
	}
}

func first(s []string, n int) []string { return s[:min(len(s), n)] }
