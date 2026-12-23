package sink

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/theHabesa1/syscadence/internal/event"
	"github.com/theHabesa1/syscadence/internal/verdict"
)

var testTime = time.Date(2026, 12, 23, 10, 15, 30, 0, time.UTC)

// hostVerdict is a synthetic finding on a host.
func hostVerdict(id string, revision int) verdict.Verdict {
	v := verdict.Verdict{
		Version: "0.1.0", ID: id, Revision: revision, SessionID: "sess-" + id,
		Class: verdict.AgenticAttack, Severity: verdict.High,
		Score: 86, AgentScore: 81, OffensiveScore: 90,
		Title:     "An AI agent is running an attack on web-01",
		Summary:   "31 commands in fresh shells, tools from three classes, 2>&1 on most of them.",
		FirstSeen: testTime.Add(-10 * time.Minute), LastSeen: testTime.Add(-time.Second), EmittedAt: testTime,
		Host:     event.Host{Name: "web-01", ID: "i-0123456789abcdef0", IP: "192.0.2.10", OS: "linux"},
		HostRole: "server",
		Root: &event.Process{
			PID: 4120, PPID: 812, Start: testTime.Add(-11 * time.Minute), Comm: "python3", Exe: "/usr/bin/python3",
			Argv: []string{"python3", "agent.py", "--target", "198.51.100.7"}, User: "www-data",
		},
		Container: &event.Container{ID: "c0ffee", Name: "web", Image: "example.com/web:1"},
		Framework: &verdict.Framework{Name: "ExampleAgent", Confidence: "medium"},
		Signals: []verdict.Signal{
			{ID: "agent.inline_shells", Axis: verdict.AxisAgent, Weight: 0.35, Strength: 0.9, Summary: "Many fresh shells", Evidence: []string{"sh -c 'id 2>&1 | head -n 5'"}},
			{ID: "offense.tool_fanout", Axis: verdict.AxisOffensive, Weight: 0.6, Strength: 1, Summary: "Tools from three classes", Attack: []string{"T1046", "T1059.004"}},
		},
		Metrics: verdict.Metrics{Commands: 31, DistinctCommands: 29, ThinkGaps: 12, ThinkGapP50Ms: 6200, ThinkGapP90Ms: 18400},
		Sensors: []string{"ebpf"},
	}
	v.Finish()
	return v
}

// cloudVerdict is a synthetic finding about an access key.
func cloudVerdict(id string) verdict.Verdict {
	v := verdict.Verdict{
		ID: id, Revision: 1, SessionID: "sess-" + id, Class: verdict.AgenticAttack, Severity: verdict.Critical,
		Score: 93, AgentScore: 80, OffensiveScore: 95, Title: "One access key probes many services", Summary: "42 calls, 31 denied.",
		FirstSeen: testTime.Add(-5 * time.Minute), LastSeen: testTime, EmittedAt: testTime,
		Cloud: &event.Cloud{
			Provider: "aws", Account: "111122223333", Region: "us-east-1", Principal: "arn:aws:iam::111122223333:user/ci-deploy",
			Credential: "AKIAIOSFODNN7EXAMPLE", SourceIP: "203.0.113.10",
		},
		Signals: []verdict.Signal{{ID: "cloud.permission_probe", Axis: verdict.AxisOffensive, Weight: 0.55, Strength: 1, Attack: []string{"T1580"}}},
	}
	v.Finish()
	return v
}

func verdicts(n int) []verdict.Verdict {
	out := make([]verdict.Verdict, n)
	for i := range out {
		out[i] = hostVerdict("v"+string(rune('a'+i/26))+string(rune('a'+i%26)), 1)
	}
	return out
}

// received is one request as the fake receiver saw it.
type received struct {
	method, path, query string
	header              http.Header
	host                string
	body                []byte
}

func (r received) json(t *testing.T, into any) {
	t.Helper()
	if err := json.Unmarshal(r.body, into); err != nil {
		t.Fatalf("body is not JSON: %v\n%.300s", err, r.body)
	}
}

// fakeServer records requests and answers with a function.
type fakeServer struct {
	*httptest.Server
	mu   sync.Mutex
	reqs []received
}

func newServer(t *testing.T, answer func(n int, r received, w http.ResponseWriter)) *fakeServer {
	t.Helper()
	f := &fakeServer{}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read request: %v", err)
		}
		rec := received{r.Method, r.URL.Path, r.URL.RawQuery, r.Header.Clone(), r.Host, body}
		f.mu.Lock()
		f.reqs = append(f.reqs, rec)
		n := len(f.reqs)
		f.mu.Unlock()
		answer(n, rec, w)
	}))
	t.Cleanup(f.Close)
	return f
}

func (f *fakeServer) requests() []received {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]received(nil), f.reqs...)
}

func (f *fakeServer) address(t *testing.T) *url.URL {
	t.Helper()
	u, err := url.Parse(f.URL)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func status(code int) func(int, received, http.ResponseWriter) {
	return func(_ int, _ received, w http.ResponseWriter) { w.WriteHeader(code) }
}

// testClient does not wait. It records the pauses it was asked to make.
type pauses struct {
	mu   sync.Mutex
	list []time.Duration
}

func (p *pauses) all() []time.Duration {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]time.Duration(nil), p.list...)
}

func testClient(t *testing.T) (*client, *pauses) {
	t.Helper()
	c, p := newClient(), &pauses{}
	c.now = func() time.Time { return testTime }
	c.sleep = func(ctx context.Context, d time.Duration) error {
		p.mu.Lock()
		p.list = append(p.list, d)
		p.mu.Unlock()
		return ctx.Err()
	}
	t.Cleanup(c.http.CloseIdleConnections)
	return c, p
}

// fixedToken is a token source that needs no server.
func fixedToken(c *client, value string) *cache[secret] {
	return newCache(c.now, func(context.Context) (credential[secret], error) {
		return credential[secret]{value: secret(value), expires: testTime.Add(time.Hour)}, nil
	})
}

func mustNotContain(t *testing.T, err error, secrets ...string) {
	t.Helper()
	if err == nil {
		t.Fatal("no error")
	}
	for _, s := range secrets {
		if strings.Contains(err.Error(), s) {
			t.Errorf("the error shows a secret: %q in %q", s, err)
		}
	}
}
