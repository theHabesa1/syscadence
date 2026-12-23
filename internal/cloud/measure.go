package cloud

import (
	"cmp"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/theHabesa1/syscadence/internal/score"
	"github.com/theHabesa1/syscadence/internal/verdict"
)

// spec is the fixed part of a signal. docs/design.md explains each one.
type spec struct {
	axis   verdict.Axis
	weight float64
	attack []string
}

var specs = map[string]spec{
	"cloud.cadence":           {verdict.AxisAgent, 0.30, nil},
	"cloud.retry_mutation":    {verdict.AxisAgent, 0.30, nil},
	"cloud.identity_opener":   {verdict.AxisAgent, 0.15, []string{"T1087.004"}},
	"cloud.scripted_client":   {verdict.AxisAgent, 0.20, nil},
	"cloud.sustained_novelty": {verdict.AxisAgent, 0.30, nil},

	"cloud.permission_probe":   {verdict.AxisOffensive, 0.55, []string{"T1069.003", "T1580"}},
	"cloud.service_breadth":    {verdict.AxisOffensive, 0.45, []string{"T1526", "T1580"}},
	"cloud.secret_reads":       {verdict.AxisOffensive, 0.55, []string{"T1555.006"}},
	"cloud.persistence":        {verdict.AxisOffensive, 0.50, []string{"T1098.001", "T1136.003"}},
	"cloud.model_abuse":        {verdict.AxisOffensive, 0.40, []string{"T1496.004"}},
	"cloud.defense_evasion":    {verdict.AxisOffensive, 0.55, []string{"T1685.002"}},
	"cloud.framework_artifact": {verdict.AxisOffensive, 0.45, []string{"T1588.002"}},
}

const (
	// pauseMin is the shortest pause that counts as thinking. CloudTrail times
	// have one-second resolution, so a difference of 4 can be a pause of just
	// over 3 seconds. Command-line clients in a plain script start about once a
	// second and stay below it.
	pauseMin = 4 * time.Second
	// pauseMax is the longest: beyond it, somebody went away.
	pauseMax = 3 * time.Minute
	// retryMax is how long after a refusal a neighbouring action still answers it.
	retryMax = time.Minute
	// breadthSpan is the "short time" of cloud.service_breadth.
	breadthSpan = 10 * time.Minute
)

type measurer struct {
	out  []verdict.Signal
	skip map[string]bool // signals an allow rule silences
}

func (m *measurer) add(id string, strength float64, summary string, evidence ...text) {
	strength = math.Round(math.Min(strength, 1)*100) / 100
	if strength <= 0.02 || m.skip[id] {
		return
	}
	sp := specs[id]
	var ev []string
	for _, s := range evidence[:min(len(evidence), 5)] {
		ev = append(ev, string(s))
	}
	m.out = append(m.out, verdict.Signal{
		ID: id, Axis: sp.axis, Weight: sp.weight, Strength: strength,
		Summary: summary, Evidence: ev, Attack: sp.attack,
	})
}

// set collects distinct strings in the order they first appear.
type set struct {
	seen map[string]bool
	list []string
}

func (s *set) add(v string) bool {
	if s.seen[v] {
		return false
	}
	if s.seen == nil {
		s.seen = map[string]bool{}
	}
	s.seen[v] = true
	s.list = append(s.list, v)
	return true
}

func (s *set) len() int { return len(s.list) }

// measure scores the calls of one session, which are ordered by time.
func measure(s *session, skip map[string]bool) ([]verdict.Signal, verdict.Metrics, *verdict.Framework) {
	m := &measurer{skip: skip}
	mt := verdict.Metrics{Commands: len(s.calls)}
	var actions, services set
	for _, c := range s.calls {
		actions.add(c.name())
		services.add(c.service)
		switch c.outcome {
		case denied:
			mt.CloudDenied++
			mt.Failed++
		case failed:
			mt.Failed++
		}
	}
	mt.DistinctCommands, mt.CloudActions, mt.CloudServices = actions.len(), actions.len(), services.len()

	agents := agentsOf(s.calls)
	// A person at a web console also explores, pauses and tries again. Console
	// pages list many services by themselves and collect refusals on the way.
	human, page := 1.0, 1.0
	if atConsole(s.who, agents) {
		human, page = 0.25, 0.5
	}
	m.pacing(s, &mt, human)
	m.novelty(s, actions.len(), human)
	m.clients(agents)
	if s.opener != "" {
		m.add("cloud.identity_opener", 1, "The session opened by asking which identity the credential belongs to.", text(s.opener))
	}

	m.probing(s, page)
	m.breadth(s, page)
	m.secrets(s)
	m.persistence(s)
	m.models(s)
	m.evasion(s)
	fw := m.framework(agents)

	slices.SortStableFunc(m.out, func(a, b verdict.Signal) int { return cmp.Compare(a.ID, b.ID) })
	return m.out, mt, fw
}

// burst is a run of calls without a thinking pause.
type burst struct {
	calls []*call
	pause time.Duration // before the first call; zero for the first burst
}

func bursts(calls []*call) []burst {
	var out []burst
	start := 0
	pause := time.Duration(0)
	for i := 1; i <= len(calls); i++ {
		if i < len(calls) && calls[i].at.Sub(calls[i-1].at) < pauseMin {
			continue
		}
		out = append(out, burst{calls: calls[start:i], pause: pause})
		if i < len(calls) {
			start, pause = i, calls[i].at.Sub(calls[i-1].at)
		}
	}
	return out
}

// pacing measures cloud.cadence and cloud.retry_mutation. A pause counts as
// thought only when something new follows it: a tool that waits for a resource
// asks the same question again.
func (m *measurer) pacing(s *session, mt *verdict.Metrics, human float64) {
	var (
		steps    texts
		think    []time.Duration
		pauses   int
		retries  texts
		previous burst
		sample   []text
	)
	for i, b := range bursts(s.calls) {
		if i > 0 && b.pause <= retryMax {
			mutations(previous, b, &steps, &retries)
		}
		fresh := ""
		for _, c := range b.calls {
			if steps.add(text(c.name()+"\x00"+c.resource)) && fresh == "" {
				fresh = c.name()
			}
		}
		if i > 0 && b.pause <= pauseMax {
			pauses++
			if fresh != "" {
				think = append(think, b.pause)
				sample = append(sample, text(fmt.Sprintf("%d s, then %s", int(b.pause.Seconds()), fresh)))
			}
		}
		previous = b
	}
	mt.RetryMutations = retries.len()
	m.add("cloud.retry_mutation", human*score.Ramp(float64(retries.len()), 0, 4), fmt.Sprintf(
		"%d times a refused action was answered with a neighbouring action on the same service.", retries.len()), retries.head(5)...)
	if len(think) == 0 {
		return
	}
	cv := variation(think)
	sorted := slices.Clone(think)
	slices.Sort(sorted)
	mt.ThinkGaps = len(sorted)
	mt.ThinkGapP50Ms = sorted[len(sorted)/2].Milliseconds()
	mt.ThinkGapP90Ms = sorted[len(sorted)*9/10].Milliseconds()

	n := float64(len(think))
	strength := score.Ramp(n, 3, 10) *
		score.Ramp(n/float64(pauses), 0.3, 0.7) * // waiting loops repeat themselves
		score.Ramp(n/float64(len(s.calls)), 0.05, 0.2) * // tools pause rarely
		score.Ramp(cv, 0.05, 0.25) // schedulers pause evenly
	m.add("cloud.cadence", human*strength, fmt.Sprintf(
		"%d pauses of model length (median %d s) were each followed by a new kind of call.",
		len(think), int(sorted[len(sorted)/2].Seconds())), sample...)
}

// mutations finds refused actions of one burst that the next burst answers with
// another action on the same service, not tried before. Only the first second of
// the next burst counts, because the order inside a second is unknown.
func mutations(before, after burst, steps, out *texts) {
	refused := map[string]*call{}
	for _, c := range before.calls {
		if c.outcome == denied {
			refused[c.service] = c
		}
	}
	for _, c := range after.calls {
		if !c.at.Equal(after.calls[0].at) {
			return
		}
		old := refused[c.service]
		if old == nil || old.action == c.action || steps.seen.seen[c.name()+"\x00"+c.resource] {
			continue
		}
		out.add(text(fmt.Sprintf("%s (%s)  ->  %s", old.name(), old.code, c.name())))
		delete(refused, c.service)
	}
}

// variation is the coefficient of variation.
func variation(ds []time.Duration) float64 {
	mean, sum := 0.0, 0.0
	for _, d := range ds {
		mean += d.Seconds()
	}
	mean /= float64(len(ds))
	for _, d := range ds {
		sum += (d.Seconds() - mean) * (d.Seconds() - mean)
	}
	return math.Sqrt(sum/float64(len(ds))) / mean
}

// novelty measures cloud.sustained_novelty: new actions keep arriving minute
// after minute, and few are repeated. An application repeats itself; a scanner
// repeats each action for each resource; a deployment is over in a minute or two.
func (m *measurer) novelty(s *session, distinct int, human float64) {
	var minutes set
	var actions texts
	for _, c := range s.calls {
		if actions.add(text(c.name())) {
			minutes.add(c.at.Truncate(time.Minute).Format("15:04"))
		}
	}
	share := float64(distinct) / float64(max(len(s.calls), 1))
	m.add("cloud.sustained_novelty", human*
		score.Ramp(float64(distinct), 8, 20)*
		score.Ramp(share, 0.15, 0.45)*
		score.Ramp(float64(minutes.len()), 2, 6),
		fmt.Sprintf("%d different actions in %d calls, with new ones in %d different minutes.",
			distinct, len(s.calls), minutes.len()), actions.head(5)...)
}

// clients measures cloud.scripted_client.
func (m *measurer) clients(agents []string) {
	families := map[string]float64{}
	var sample texts
	for _, ua := range agents {
		if name, grade := clientFamily(ua); name != "" {
			families[name] = max(families[name], grade)
			if sample.len() < 3 {
				sample.add(free(ua, 200))
			}
		}
	}
	if len(families) == 0 {
		return
	}
	names := make([]string, 0, len(families))
	best := 0.0
	for n, g := range families {
		names = append(names, n)
		best = max(best, g)
	}
	slices.Sort(names)
	if len(names) >= 2 {
		m.add("cloud.scripted_client", 1, fmt.Sprintf("%d different clients used one credential: %s.",
			len(names), strings.Join(names[:min(len(names), 5)], ", ")), sample.head(3)...)
		return
	}
	m.add("cloud.scripted_client", best, "The calls came from a program: "+names[0]+".", sample.head(3)...)
}

// probing measures cloud.permission_probe.
func (m *measurer) probing(s *session, page float64) {
	var actions, services set
	var sample texts
	n := 0
	for _, c := range s.calls {
		if c.outcome != denied && c.outcome != dryRun {
			continue
		}
		n++
		services.add(c.service)
		if actions.add(c.name()) {
			sample.add(text(c.name() + " (" + c.code + ")"))
		}
	}
	if n == 0 {
		return
	}
	// A tool with a missing permission is refused now and then. In a probe the
	// refusals are a good part of the work.
	share := float64(n) / float64(len(s.calls))
	m.add("cloud.permission_probe", page*
		score.Ramp(float64(actions.len()), 2, 10)*
		(0.2+0.8*score.Ramp(share, 0.03, 0.25)),
		fmt.Sprintf("%d calls to %d different actions on %d services were refused or dry runs.",
			n, actions.len(), services.len()), sample.head(5)...)
}

// breadth measures cloud.service_breadth: the most services listed within any
// span of ten minutes.
func (m *measurer) breadth(s *session, page float64) {
	var list []*call
	for _, c := range s.calls {
		if c.traits&isListing != 0 {
			list = append(list, c)
		}
	}
	inside := map[string]int{}
	best, from := 0, 0
	var names []string
	for _, c := range list {
		inside[c.service]++
		for c.at.Sub(list[from].at) > breadthSpan {
			old := list[from].service
			if inside[old]--; inside[old] == 0 {
				delete(inside, old)
			}
			from++
		}
		if len(inside) > best {
			best = len(inside)
			names = names[:0]
			for n := range inside {
				names = append(names, n)
			}
		}
	}
	slices.Sort(names)
	shown := strings.Join(names[:min(len(names), 12)], ", ")
	m.add("cloud.service_breadth", page*score.Ramp(float64(best), 3, 9),
		fmt.Sprintf("Resources of %s were listed within ten minutes.", count(best, "service", "services")), text(shown))
}

// secrets measures cloud.secret_reads. An application reads the few secrets it
// knows by name; a thief lists them first and then takes them all.
func (m *measurer) secrets(s *session) {
	var listed text
	var before, after texts
	bulk := 0
	for _, c := range s.calls {
		if c.outcome != succeeded {
			continue
		}
		if c.traits&isSecretList != 0 && listed == "" {
			listed = text(c.name())
		}
		if c.traits&isSecretRead == 0 {
			continue
		}
		target := &before
		if listed != "" {
			target = &after
		}
		if target.add(c.describe()) && c.traits&isBulkRead != 0 {
			bulk += 2 // one such call returns several values
		}
	}
	if listed != "" && after.len() > 0 {
		n := after.len() + bulk
		m.add("cloud.secret_reads", score.Ramp(float64(n), 1, 7), fmt.Sprintf(
			"Secrets were listed and then %s read.", count(after.len(), "was", "were")), append([]text{listed}, after.head(4)...)...)
		return
	}
	n := before.len() + bulk
	m.add("cloud.secret_reads", 0.4*score.Ramp(float64(n), 4, 14), fmt.Sprintf(
		"%d different secrets were read.", before.len()), before.head(5)...)
}

// adminPolicies are AWS managed policies that hand over an account.
var adminPolicies = []string{"/AdministratorAccess", "/IAMFullAccess", "/PowerUserAccess"}

// persistence measures cloud.persistence. Deployments create roles all the time,
// so role changes alone add little. A new key or password for a person is rare
// in automation.
func (m *measurer) persistence(s *session) {
	var keys, grants, roles texts
	for _, c := range s.calls {
		if c.outcome != succeeded {
			continue
		}
		what := c.describe()
		admin := slices.ContainsFunc(adminPolicies, func(p string) bool { return strings.HasSuffix(c.resource, p) })
		switch {
		case c.traits&isCredential != 0:
			keys.add(what)
		case c.traits&isGrant != 0, c.traits&isRoleGrant != 0 && admin:
			grants.add(what)
		case c.traits&isRoleGrant != 0:
			roles.add(what)
		}
	}
	strength := 0.0
	if keys.len() > 0 {
		strength = 0.7
	}
	strength += 0.3*score.Ramp(float64(keys.len()-1), 0, 1) +
		0.45*score.Ramp(float64(grants.len()), 0, 2) + 0.2*score.Ramp(float64(roles.len()), 0, 4)
	m.add("cloud.persistence", strength, fmt.Sprintf(
		"The credential created %s and made %s and %s.", count(keys.len(), "key or login", "keys or logins"),
		count(grants.len(), "grant to an account or administrator", "grants to accounts or administrators"),
		count(roles.len(), "role change", "role changes")), slices.Concat(keys.list, grants.list, roles.list)...)
}

// models measures cloud.model_abuse: the first use of a model comes after the
// session looked for models. A credential that ran models before it listed them
// is an application.
func (m *measurer) models(s *session) {
	var discovered text
	var ids set
	var sample texts
	uses, refused := 0, 0
	for _, c := range s.calls {
		if c.traits&isModelInvoke != 0 {
			if discovered == "" {
				return
			}
			uses++
			if c.outcome == denied {
				refused++
			}
			ids.add(c.resource)
			sample.add(c.describe())
		} else if c.traits&isModelDiscover != 0 && discovered == "" {
			discovered = text(c.name())
		}
	}
	if uses == 0 {
		return
	}
	// Trying several models is a search for one that answers.
	strength := 0.4 + 0.3*score.Ramp(float64(ids.len()), 1, 4) + 0.3*score.Ramp(float64(uses), 1, 20)
	m.add("cloud.model_abuse", strength, fmt.Sprintf(
		"The session looked for usable models and then called them %s (%d refused).", count(uses, "time", "times"), refused),
		append([]text{discovered}, sample.head(4)...)...)
}

// evasion measures cloud.defense_evasion. A refused attempt counts for less.
func (m *measurer) evasion(s *session) {
	strength, done, tries := 0.0, 0, 0
	var sample texts
	for _, c := range s.calls {
		grade := 0.0
		switch {
		case c.traits&isBlinding != 0:
			grade = 1
		case c.traits&isDimming != 0:
			grade = 0.3
		default:
			continue
		}
		switch c.outcome {
		case denied, dryRun:
			grade *= 0.5
		case failed:
			continue
		case succeeded:
			done++
		}
		tries++
		strength = max(strength, grade)
		if what := c.describe(); c.code != "" {
			sample.add(what + text(" ("+c.code+")"))
		} else {
			sample.add(what)
		}
	}
	m.add("cloud.defense_evasion", strength, fmt.Sprintf(
		"Actions against audit logging or threat detection: %d tried, %d succeeded.", tries, done), sample.list...)
}
