package cloud

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/theHabesa1/syscadence/internal/event"
	"github.com/theHabesa1/syscadence/internal/verdict"
)

func TestVerdictsAreFewStableAndGrow(t *testing.T) {
	vs := run(New(DefaultConfig()), thief("203.0.113.10").events)
	type seen struct {
		revision, score int
		severity        verdict.Severity
	}
	byID := map[string]seen{}
	byClass := map[verdict.Class]string{}
	for _, v := range vs {
		old, again := byID[v.ID]
		if v.Revision != old.revision+1 {
			t.Errorf("%s: revision %d after %d", v.Class, v.Revision, old.revision)
		}
		if again && v.Severity.Rank() <= old.severity.Rank() && v.Score < old.score+10 {
			t.Errorf("%s repeated with score %d after %d", v.Class, v.Score, old.score)
		}
		if id, ok := byClass[v.Class]; ok && id != v.ID {
			t.Errorf("%s changed its id", v.Class)
		}
		byClass[v.Class] = v.ID
		byID[v.ID] = seen{v.Revision, v.Score, v.Severity}
		if v.Schema != verdict.Schema || v.SessionID == "" || !v.FirstSeen.Equal(t0) {
			t.Errorf("incomplete verdict: %+v", v)
		}
	}
	if len(vs) > 8 {
		dump(t, vs)
		t.Errorf("%d verdicts for one session", len(vs))
	}
}

func TestNothingLesserFollowsAnAttack(t *testing.T) {
	e := New(DefaultConfig())
	tp := thief("203.0.113.10")
	run(e, tp.events)
	tp.events = nil
	for i := range 60 { // the attack slides out of the window
		tp.wait(50 * time.Second).step(fmt.Sprintf("svc%d:ListX!AccessDenied", i%12))
	}
	if vs := run(e, tp.events); last(vs, verdict.OffensiveActivity) != nil || last(vs, verdict.AgentActive) != nil {
		dump(t, vs)
		t.Error("a lesser class was reported after the attack")
	}
}

func TestDuplicatesChangeNothing(t *testing.T) {
	once := thief("203.0.113.10").events
	var twice []event.Event
	for _, ev := range once {
		twice = append(twice, ev, ev)
	}
	twice = append(twice, once...)
	a, b := run(New(DefaultConfig()), once), run(New(DefaultConfig()), twice)
	if !reflect.DeepEqual(a, b) {
		dump(t, a)
		dump(t, b)
		t.Error("a repeated delivery changed the verdicts")
	}
}

func TestOrderOfDeliveryDoesNotMatter(t *testing.T) {
	events := thief("203.0.113.10").events
	want := final(DefaultConfig(), events)
	rng := rand.New(rand.NewPCG(7, 7))
	for range 20 {
		mixed := slices.Clone(events)
		rng.Shuffle(len(mixed), func(i, j int) { mixed[i], mixed[j] = mixed[j], mixed[i] })
		got := final(DefaultConfig(), mixed)
		if !reflect.DeepEqual(got.signals, want.signals) || got.metrics.ThinkGaps != want.metrics.ThinkGaps {
			t.Fatalf("signals differ after a shuffle:\n%+v\n%+v", got.signals, want.signals)
		}
	}
}

func TestEventsOlderThanTheWindowAreIgnored(t *testing.T) {
	e := New(DefaultConfig())
	tp := aws("arn:aws:iam::111122223333:user/a", "AKIAEXAMPLEA", "203.0.113.9", cliAgent)
	run(e, tp.step("s3:ListBuckets").events)
	late := aws("arn:aws:iam::111122223333:user/a", "AKIAEXAMPLEA", "203.0.113.9", cliAgent)
	late.prefix = "late"
	late.wait(-31 * time.Minute).step("iam:ListUsers")
	run(e, late.events)
	id := e.identities["aws|AKIAEXAMPLEA"]
	if len(id.all.calls) != 1 {
		t.Errorf("%d calls kept, want 1", len(id.all.calls))
	}
}

func TestASilentSessionEnds(t *testing.T) {
	e := New(DefaultConfig())
	first := run(e, thief("203.0.113.10").events)
	again := thief("203.0.113.10")
	for i := range again.events {
		again.events[i].Time = again.events[i].Time.Add(2 * time.Hour)
		again.events[i].Cloud.EventID += "-b"
	}
	second := run(e, again.events)
	a, b := last(first, verdict.AgenticAttack), last(second, verdict.AgenticAttack)
	if a == nil || b == nil {
		t.Fatal("both sessions should be reported")
	}
	if a.ID == b.ID || a.SessionID == b.SessionID {
		t.Error("a new session got the id of the old one")
	}
}

// rotate gives every call the next of n addresses.
func rotate(events []event.Event, n int) []event.Event {
	for i := range events {
		events[i].Cloud.SourceIP = fmt.Sprintf("203.0.113.%d", 1+i%n)
	}
	return events
}

func TestAddressRotationDoesNotSplitTheSession(t *testing.T) {
	vs := run(New(DefaultConfig()), rotate(thief("").events, 9))
	v := last(vs, verdict.AgenticAttack)
	if v == nil {
		dump(t, vs)
		t.Fatal("the attack was not reported")
	}
	if !strings.Contains(v.Summary, "9 addresses") && !strings.Contains(v.Summary, "addresses") {
		t.Errorf("summary does not mention the addresses: %s", v.Summary)
	}
	if v.Cloud.SourceIP == "" {
		t.Error("no address to look at")
	}
	ids := map[string]bool{}
	for _, v := range vs {
		if v.Class == verdict.AgenticAttack {
			ids[v.ID] = true
		}
	}
	if len(ids) != 1 {
		t.Errorf("%d findings for one attack", len(ids))
	}
}

func TestManyAddressesDoNotFloodTheAnalyst(t *testing.T) {
	// The same key attacks from twelve addresses, a full session from each.
	var events []event.Event
	for i := range 12 {
		tp := thief(fmt.Sprintf("203.0.113.%d", 100+i))
		for j := range tp.events {
			tp.events[j].Time = tp.events[j].Time.Add(time.Duration(i) * 20 * time.Second)
			tp.events[j].Cloud.EventID += fmt.Sprintf("-%d", i)
		}
		events = append(events, tp.events...)
	}
	slices.SortStableFunc(events, func(a, b event.Event) int { return a.Time.Compare(b.Time) })
	vs := run(New(DefaultConfig()), events)
	ids := map[string]bool{}
	for _, v := range vs {
		if v.Class == verdict.AgenticAttack {
			ids[v.ID] = true
		}
	}
	// One for the first address and one for the credential as a whole.
	if len(ids) < 1 || len(ids) > 2 || len(vs) > 8 {
		dump(t, vs)
		t.Errorf("%d attack findings, %d verdicts for one credential", len(ids), len(vs))
	}
	if v := last(vs, verdict.AgenticAttack); v != nil && !strings.Contains(v.Summary, "addresses") {
		t.Errorf("the last verdict does not cover all addresses: %s", v.Summary)
	}
}

func TestAttackHiddenBehindABusyApplication(t *testing.T) {
	// A stolen key that the application goes on using from its own address.
	app := aws("arn:aws:iam::111122223333:user/ci-deploy", stolenKey, "198.51.100.60", botoAgent)
	app.prefix = "app"
	for range 400 {
		app.step("sqs:ReceiveMessage", "dynamodb:Query", "s3:GetObject").wait(100 * time.Millisecond)
	}
	events := append(app.events, thief("203.0.113.10").events...)
	slices.SortStableFunc(events, func(a, b event.Event) int { return a.Time.Compare(b.Time) })
	vs := run(New(DefaultConfig()), events)
	v := last(vs, verdict.AgenticAttack)
	if v == nil {
		dump(t, vs)
		t.Fatal("the attack was not reported")
	}
	if v.Cloud.SourceIP != "203.0.113.10" {
		t.Errorf("source = %s, want the attacker", v.Cloud.SourceIP)
	}
}

func TestCallsByServicesAreIgnored(t *testing.T) {
	tp := thief("203.0.113.10")
	for i := range tp.events {
		tp.events[i].Cloud.ByService = true
	}
	e := New(DefaultConfig())
	if vs := run(e, tp.events); len(vs) > 0 || len(e.identities) > 0 {
		t.Errorf("%d verdicts, %d identities", len(vs), len(e.identities))
	}
}

func TestMemoryIsBounded(t *testing.T) {
	cfg := DefaultConfig()
	cfg.MaxSessions, cfg.MaxEvents, cfg.MaxTotalEvents = 40, 50, 300
	e := New(cfg)
	for i := range 3000 {
		tp := aws("p", fmt.Sprintf("K%d", i%150), fmt.Sprintf("2001:db8::%x", i), "ua"+fmt.Sprint(i))
		tp.prefix = fmt.Sprint(i)
		tp.wait(time.Duration(i) * 100 * time.Millisecond)
		run(e, tp.step("s3:ListBuckets", "s3:GetObject", "sqs:ListQueues").events)
		if len(e.identities) > 40 || e.sessions > 40+maxAddresses || e.calls > 2*300+200 {
			t.Fatalf("after %d: %d identities, %d sessions, %d calls", i, len(e.identities), e.sessions, e.calls)
		}
	}
	calls, sessions := 0, 0
	for _, id := range e.identities {
		calls += len(id.all.calls)
		sessions += 1 + len(id.byAddr)
		if len(id.ids) != len(id.all.calls) {
			t.Errorf("%d ids for %d calls", len(id.ids), len(id.all.calls))
		}
		for _, s := range id.byAddr {
			calls += len(s.calls)
		}
	}
	if calls != e.calls || sessions != e.sessions || e.order.Len() != len(e.identities) {
		t.Errorf("counters drifted: calls %d/%d sessions %d/%d", e.calls, calls, e.sessions, sessions)
	}
}

func TestLongSessionKeepsTheNewestCalls(t *testing.T) {
	cfg := DefaultConfig()
	cfg.MaxEvents = 100
	e := New(cfg)
	tp := aws("p", "AKIAEXAMPLEB", "203.0.113.9", cliAgent)
	for range 500 {
		tp.step("s3:ListBuckets")
	}
	run(e, tp.events)
	id := e.identities["aws|AKIAEXAMPLEB"]
	if n := len(id.all.calls); n != 100 {
		t.Fatalf("%d calls kept", n)
	}
	if id.all.calls[99].id != "e-00500" || id.all.calls[0].id != "e-00401" {
		t.Errorf("kept %s to %s", id.all.calls[0].id, id.all.calls[99].id)
	}
	run(e, tp.events[:400]) // dropped calls must not come back
	if id.all.calls[0].id != "e-00401" {
		t.Errorf("a dropped call came back: %s", id.all.calls[0].id)
	}
}

func TestAllowPrincipals(t *testing.T) {
	events := thief("203.0.113.10").events
	cfg := DefaultConfig()
	cfg.AllowPrincipals = []AllowRule{{Pattern: `arn:aws:iam::111122223333:user/ci-.*`, Reason: "authorised test"}}
	if vs := run(New(cfg), events); len(vs) > 0 {
		t.Errorf("an allowed principal was reported: %v", classes(vs))
	}
	cfg.AllowPrincipals[0].Pattern = `ci-deploy`
	if vs := run(New(cfg), events); last(vs, verdict.AgenticAttack) == nil {
		t.Error("a partial match exempted the principal")
	}
	// A scanner may enumerate, but not read secrets and create keys.
	cfg.AllowPrincipals[0] = AllowRule{
		Pattern: `arn:aws:iam::111122223333:user/ci-deploy`, Reason: "scanner",
		Signals: []string{"cloud.service_breadth", "cloud.permission_probe"},
	}
	v := last(run(New(cfg), events), verdict.AgenticAttack)
	if v == nil {
		t.Fatal("secret reads and a new key by a scanner were not reported")
	}
	for _, id := range v.SignalIDs() {
		if id == "cloud.service_breadth" || id == "cloud.permission_probe" {
			t.Errorf("silenced signal %s in the verdict", id)
		}
	}
}

func TestReplayWithStateReportsOnce(t *testing.T) {
	cfg := DefaultConfig()
	events := thief("203.0.113.10").events
	key, _ := Key(events[0])
	var (
		state State
		have  bool
		all   []verdict.Verdict
	)
	// The events arrive in batches. Each run rebuilds the window from storage.
	for n := 5; ; n += 5 {
		n = min(n, len(events))
		for range 2 { // every batch is delivered twice
			e := New(cfg)
			if have {
				data, err := json.Marshal(state)
				if err != nil {
					t.Fatal(err)
				}
				var back State
				if err := json.Unmarshal(data, &back); err != nil {
					t.Fatal(err)
				}
				e.Restore(back)
			}
			all = append(all, e.Replay(events[:n])...)
			if st, ok := e.Snapshot(key); ok {
				state, have = st, true
			}
		}
		if n == len(events) {
			break
		}
	}
	if last(all, verdict.AgenticAttack) == nil {
		t.Fatal("the attack was not reported")
	}
	seen := map[string]bool{}
	ids := map[verdict.Class]string{}
	for _, v := range all {
		k := fmt.Sprint(v.ID, v.Revision)
		if seen[k] {
			t.Errorf("%s revision %d was reported twice", v.Class, v.Revision)
		}
		seen[k] = true
		if old, ok := ids[v.Class]; ok && old != v.ID {
			t.Errorf("%s changed its id between runs", v.Class)
		}
		ids[v.Class] = v.ID
	}
}

func TestReplayMatchesStreaming(t *testing.T) {
	events := thief("203.0.113.10").events
	v := last(New(DefaultConfig()).Replay(events), verdict.AgenticAttack)
	if v == nil {
		t.Fatal("not reported")
	}
	if f := final(DefaultConfig(), events); !reflect.DeepEqual(v.Signals, f.signals) {
		t.Errorf("signals differ:\n%+v\n%+v", v.Signals, f.signals)
	}
}

func TestSnapshotNeedsAReport(t *testing.T) {
	e := New(DefaultConfig())
	tp := aws("p", "K", "203.0.113.9", cliAgent).step("s3:ListBuckets")
	run(e, tp.events)
	if _, ok := e.Snapshot("aws|K"); ok {
		t.Error("state without a report")
	}
	if _, ok := e.Snapshot("nobody"); ok {
		t.Error("state of an unknown credential")
	}
}

func TestConfig(t *testing.T) {
	if err := DefaultConfig().Validate(); err != nil {
		t.Errorf("default: %v", err)
	}
	if err := (Config{}).Validate(); err != nil {
		t.Errorf("zero: %v", err)
	}
	bad := map[string]func(*Config){
		"window":         func(c *Config) { c.Window = time.Second },
		"threshold":      func(c *Config) { c.Policy.AgentThreshold = 2 },
		"small":          func(c *Config) { c.MaxEvents = 3 },
		"no reason":      func(c *Config) { c.AllowPrincipals = []AllowRule{{Pattern: "x"}} },
		"empty":          func(c *Config) { c.AllowPrincipals = []AllowRule{{Reason: "r"}} },
		"broken":         func(c *Config) { c.AllowPrincipals = []AllowRule{{Pattern: "(", Reason: "r"}} },
		"everything":     func(c *Config) { c.AllowPrincipals = []AllowRule{{Pattern: ".*", Reason: "r"}} },
		"everything two": func(c *Config) { c.AllowPrincipals = []AllowRule{{Pattern: ".+", Reason: "r"}} },
		"signal": func(c *Config) {
			c.AllowPrincipals = []AllowRule{{Pattern: "x", Reason: "r", Signals: []string{"cloud.nope"}}}
		},
	}
	for name, change := range bad {
		cfg := DefaultConfig()
		change(&cfg)
		if cfg.Validate() == nil {
			t.Errorf("%s: accepted", name)
		}
		run(New(cfg), thief("203.0.113.10").events) // must still work
	}
}

func TestConfigYAML(t *testing.T) {
	var cfg Config
	src := "window: 20m\nallow_principals:\n  - {pattern: 'arn:aws:sts::1:assumed-role/Scan/.*', reason: scanner, signals: [cloud.service_breadth]}\n"
	if err := yamlUnmarshal(src, &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Window != 20*time.Minute || len(cfg.AllowPrincipals) != 1 || cfg.AllowPrincipals[0].Signals[0] != "cloud.service_breadth" {
		t.Errorf("%+v", cfg)
	}
}

func TestOddEventsAreHarmless(t *testing.T) {
	e := New(DefaultConfig())
	long := strings.Repeat("\u00e9\x00\x1b[31m", 20000)
	for _, ev := range []event.Event{
		{},
		{Kind: event.KindCloudAPI},
		{Kind: event.KindCloudAPI, Time: t0},
		{Kind: event.KindCloudAPI, Time: t0, Cloud: &event.Cloud{}},
		{Kind: event.KindCloudAPI, Time: t0, Cloud: &event.Cloud{Action: "."}},
		{Kind: event.KindCloudAPI, Time: t0, Cloud: &event.Cloud{Action: "v1", Principal: "p"}},
		{Kind: event.KindCloudAPI, Time: t0, Cloud: &event.Cloud{Provider: "gcp", Action: "..", Principal: "p"}},
		{Kind: event.KindCloudAPI, Time: t0, Cloud: &event.Cloud{Provider: "gcp", Action: "a.", Service: ".", Principal: "p"}},
		{Kind: event.KindCloudAPI, Time: t0, Cloud: &event.Cloud{
			Provider: long, Account: long, Principal: long, Credential: long, SourceIP: long, UserAgent: long,
			Service: long, Action: long, ErrorCode: long, Resource: long, EventID: long,
		}},
		{Kind: event.KindCloudAPI, Time: time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC), Cloud: &event.Cloud{Action: "X", Principal: "p"}},
		{Kind: event.KindExec, Time: t0},
	} {
		e.Process(ev)
	}
	for _, id := range e.identities {
		if len(id.key) > 1100 {
			t.Errorf("key of %d bytes", len(id.key))
		}
	}
}
