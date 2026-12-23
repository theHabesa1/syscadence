package sink

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/theHabesa1/syscadence/internal/verdict"
)

func TestJSONLWritesAndAppends(t *testing.T) {
	path := filepath.Join(t.TempDir(), "out.jsonl")
	s, err := FromConfig(Config{Type: "jsonl", File: path})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Go(func() {
			if err := s.Send(t.Context(), []verdict.Verdict{hostVerdict(fmt.Sprint("a", i), 1), hostVerdict(fmt.Sprint("b", i), 1)}); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for line := range strings.Lines(string(data)) {
		var v verdict.Verdict
		if err := json.Unmarshal([]byte(line), &v); err != nil {
			t.Fatalf("broken line: %v", err)
		}
		seen[v.ID] = true
	}
	if len(seen) != 40 {
		t.Errorf("%d verdicts, want 40", len(seen))
	}
	if !strings.Contains(string(data), "2>&1") {
		t.Error("shell operators are escaped and cannot be searched")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", info.Mode().Perm())
	}
}

func TestJSONLSurvivesRotation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "out.jsonl")
	s, err := FromConfig(Config{Type: "jsonl", File: path})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Send(t.Context(), verdicts(1)); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatal(err)
	}
	if err := s.Send(t.Context(), verdicts(1)); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(path); err != nil || info.Size() == 0 {
		t.Errorf("nothing in the new file: %v", err)
	}
}

type tornWriter struct {
	strings.Builder
	fail bool
}

func (w *tornWriter) Write(p []byte) (int, error) {
	if w.fail {
		w.fail = false
		n, _ := w.Builder.Write(p[:10])
		return n, errors.New("disk full")
	}
	return w.Builder.Write(p)
}

func TestJSONLStartsANewLineAfterATornWrite(t *testing.T) {
	w := &tornWriter{fail: true}
	s := &lineSink{name: "jsonl", encode: nativeRecord, out: w}
	if err := s.Send(t.Context(), verdicts(1)); err == nil {
		t.Fatal("the failed write was not reported")
	}
	if err := s.Send(t.Context(), verdicts(1)); err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(strings.TrimSpace(w.String()), "\n")
	if len(parts) != 2 || !json.Valid([]byte(parts[1])) {
		t.Errorf("%d lines", len(parts))
	}
}

func TestUnencodableVerdictIsRejectedAlone(t *testing.T) {
	path := filepath.Join(t.TempDir(), "out.jsonl")
	s, err := FromConfig(Config{Type: "jsonl", File: path})
	if err != nil {
		t.Fatal(err)
	}
	in := verdicts(3)
	in[1].FirstSeen = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)
	err = s.Send(t.Context(), in)
	var pe *PartialError
	if !errors.As(err, &pe) || len(pe.Items) != 1 || pe.Items[0].Index != 1 || !errors.Is(err, ErrRejected) {
		t.Errorf("got %v", err)
	}
}

func TestRapid7(t *testing.T) {
	srv := newServer(t, status(http.StatusNoContent))
	c, _ := testClient(t)
	u := srv.address(t).JoinPath("ingest", "secret-token-123")
	s := newRapid7("rapid7", c, u)
	big := hostVerdict("big", 1)
	big.Root.Argv = []string{strings.Repeat("A", 300_000)}
	if err := s.Send(t.Context(), []verdict.Verdict{hostVerdict("one", 1), big}); err != nil {
		t.Fatal(err)
	}
	reqs := srv.requests()
	if len(reqs) != 1 || reqs[0].method != http.MethodPost || reqs[0].path != "/ingest/secret-token-123" || reqs[0].header.Get("Content-Type") != "application/json" {
		t.Fatalf("requests %+v", reqs)
	}
	var events []json.RawMessage
	reqs[0].json(t, &events)
	if len(events) != 2 {
		t.Fatalf("%d events", len(events))
	}
	for i, e := range events {
		if len(e) > rapid7Event {
			t.Errorf("event %d has %d bytes", i, len(e))
		}
		var v verdict.Verdict
		if err := json.Unmarshal(e, &v); err != nil || v.Vendor != verdict.Vendor || v.EventKind != verdict.EventKind {
			t.Errorf("event %d: %+v %v", i, v, err)
		}
	}
}

func TestRapid7ErrorsHideTheAddress(t *testing.T) {
	srv := newServer(t, func(_ int, r received, w http.ResponseWriter) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = fmt.Fprintf(w, "no such hook: %s", r.path)
	})
	c, _ := testClient(t)
	u := srv.address(t).JoinPath("ingest", "secret-token-123")
	mustNotContain(t, newRapid7("rapid7", c, u).Send(t.Context(), verdicts(1)), "secret-token-123")
	srv.Close()
	mustNotContain(t, newRapid7("rapid7", c, u).Send(t.Context(), verdicts(1)), "secret-token-123")
}

func TestWebhookSplitsAndAuthenticates(t *testing.T) {
	srv := newServer(t, status(http.StatusOK))
	c, _ := testClient(t)
	s := newWebhook("webhook", c, srv.address(t), "token-0123456789")
	s.env.maxBytes = 6000
	in := verdicts(12)
	if err := s.Send(t.Context(), in); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range srv.requests() {
		if len(r.body) > 6000 {
			t.Errorf("request of %d bytes", len(r.body))
		}
		if r.header.Get("Authorization") != "Bearer token-0123456789" {
			t.Error("no bearer token")
		}
		var vs []verdict.Verdict
		r.json(t, &vs)
		got = append(got, ids(vs)...)
	}
	if len(srv.requests()) < 2 || !slices.Equal(got, ids(in)) {
		t.Errorf("%d requests, ids %v", len(srv.requests()), got)
	}
}

func TestOutageStopsTheBatch(t *testing.T) {
	srv := newServer(t, func(n int, _ received, w http.ResponseWriter) {
		if n > 1 {
			w.WriteHeader(http.StatusBadGateway)
		}
	})
	c, _ := testClient(t)
	s := newWebhook("webhook", c, srv.address(t), "")
	s.env.maxItems = 2
	err := s.Send(t.Context(), verdicts(6))
	var pe *PartialError
	if !errors.As(err, &pe) || len(pe.Items) != 4 || pe.Items[0].Index != 2 || errors.Is(err, ErrRejected) {
		t.Errorf("got %v", err)
	}
	if n := len(srv.requests()); n != 1+defaultRetry.attempts {
		t.Errorf("%d requests: chunks after the outage must not be tried", n)
	}
}

// A receiver that refuses a whole request because of one record.
func TestBadRecordIsIsolated(t *testing.T) {
	srv := newServer(t, func(_ int, r received, w http.ResponseWriter) {
		if strings.Contains(string(r.body), "POISON") {
			w.WriteHeader(http.StatusBadRequest)
		}
	})
	c, _ := testClient(t)
	s := newWebhook("webhook", c, srv.address(t), "")
	in := verdicts(100)
	in[37].Title = "POISON"
	err := s.Send(t.Context(), in)
	var pe *PartialError
	if !errors.As(err, &pe) || len(pe.Items) != 1 || pe.Items[0].Index != 37 || !errors.Is(pe.Items[0].Err, ErrRejected) {
		t.Fatalf("got %v", err)
	}
	if n := len(srv.requests()); n > 20 {
		t.Errorf("%d requests to find one record", n)
	}
}

func TestTotalRefusalIsBounded(t *testing.T) {
	srv := newServer(t, status(http.StatusBadRequest))
	c, _ := testClient(t)
	err := newWebhook("webhook", c, srv.address(t), "").Send(t.Context(), verdicts(100))
	var pe *PartialError
	if !errors.As(err, &pe) || len(pe.Items) != 100 {
		t.Fatalf("got %v", err)
	}
	rejected := 0
	for _, it := range pe.Items {
		if errors.Is(it.Err, ErrRejected) {
			rejected++
		}
	}
	if n := len(srv.requests()); n > 2*maxBisections+2 {
		t.Errorf("%d requests", n)
	}
	// Some progress, or the queue would come back with the same batch for ever.
	if rejected == 0 || rejected == 100 {
		t.Errorf("%d judged one by one", rejected)
	}
}

func TestFitKeepsWhatMatters(t *testing.T) {
	huge := strings.Repeat("ü", 200_000)
	v := hostVerdict("huge", 3)
	v.Host.Name, v.Title, v.Root.Exe, v.Signals[0].Evidence = huge, huge, huge, []string{huge, huge}
	v.Metrics.Tools = []string{huge}
	small, data, err := fit(v, 20_000)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) > 20_000 || small.ID != "huge" || small.Score != v.Score || small.Severity != v.Severity || len(small.Signals) != 2 {
		t.Errorf("%d bytes, %+v", len(data), small.ID)
	}
	if v.Host.Name != huge || v.Signals[0].Evidence[0] != huge || v.Root.Exe != huge {
		t.Error("fit changed its input")
	}
	if _, _, err := fit(v, 100); !errors.Is(err, ErrRejected) {
		t.Errorf("impossible limit: %v", err)
	}
}

var sentinelColumns = strings.Split("TimeGenerated VerdictId Revision SessionId Class VerdictSeverity Score AgentScore OffensiveScore Title Summary FirstSeen LastSeen HostName HostId HostIp HostRole RootProcess RootCommandLine RootPid ContainerId ContainerImage CloudProvider CloudAccount CloudPrincipal CloudCredential CloudSourceIp Framework FrameworkConfidence Signals Techniques Metrics SensorVersion Raw", " ")

func TestSentinelRecord(t *testing.T) {
	for name, v := range map[string]verdict.Verdict{"host": hostVerdict("h", 2), "cloud": cloudVerdict("c"), "empty": {}} {
		rec := SentinelRecord(v)
		if len(rec) != len(sentinelColumns) {
			t.Errorf("%s: %d columns, want %d", name, len(rec), len(sentinelColumns))
		}
		for _, c := range sentinelColumns {
			if _, ok := rec[c]; !ok {
				t.Errorf("%s: column %s is missing", name, c)
			}
		}
		if _, err := marshal(rec); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	rec := SentinelRecord(hostVerdict("h", 2))
	for k, want := range map[string]any{
		"TimeGenerated": "2026-12-23T10:15:30Z", "VerdictId": "h", "Revision": 2, "VerdictSeverity": "high",
		"RootPid": "4120", "RootProcess": "/usr/bin/python3", "RootCommandLine": "python3 agent.py --target 198.51.100.7",
		"ContainerImage": "example.com/web:1", "Framework": "ExampleAgent",
	} {
		if rec[k] != want {
			t.Errorf("%s = %v, want %v", k, rec[k], want)
		}
	}
	if rec := SentinelRecord(verdict.Verdict{}); rec["FirstSeen"] != nil || rec["RootPid"] != "" {
		t.Errorf("unknown values: %v %v", rec["FirstSeen"], rec["RootPid"])
	}
}

func TestSentinelSink(t *testing.T) {
	srv := newServer(t, status(http.StatusNoContent))
	c, _ := testClient(t)
	s := newSentinel("sentinel", c, srv.address(t), "dcr-00000000", SentinelStream, fixedToken(c, "tok"))
	in := verdicts(30)
	for i := range in {
		in[i].Root.Argv = []string{strings.Repeat("B", 90_000)}
		in[i].Signals[0].Evidence = []string{strings.Repeat("C", 50_000)}
	}
	if err := s.Send(t.Context(), in); err != nil {
		t.Fatal(err)
	}
	total := 0
	for _, r := range srv.requests() {
		if r.path != "/dataCollectionRules/dcr-00000000/streams/Custom-SyscadenceVerdicts" || r.query != "api-version=2023-01-01" {
			t.Errorf("address %s?%s", r.path, r.query)
		}
		if r.header.Get("Authorization") != "Bearer tok" || len(r.body) > sentinelBody {
			t.Errorf("token or size (%d) wrong", len(r.body))
		}
		var recs []map[string]json.RawMessage
		r.json(t, &recs)
		total += len(recs)
		for _, rec := range recs {
			for k, v := range rec {
				if len(v) > 64_000 {
					t.Errorf("field %s has %d bytes", k, len(v))
				}
			}
		}
	}
	if total != 30 || len(srv.requests()) < 2 {
		t.Errorf("%d records in %d requests", total, len(srv.requests()))
	}
}

func TestRefusedTokenIsRenewedOnce(t *testing.T) {
	srv := newServer(t, func(_ int, r received, w http.ResponseWriter) {
		if r.header.Get("Authorization") != "Bearer tok-2" {
			w.WriteHeader(http.StatusUnauthorized)
		}
	})
	c, _ := testClient(t)
	n := 0
	tokens := newCache(c.now, func(context.Context) (credential[secret], error) {
		n++
		return credential[secret]{value: secret(fmt.Sprint("tok-", n)), expires: testTime.Add(time.Hour)}, nil
	})
	s := newSentinel("sentinel", c, srv.address(t), "dcr-00000000", SentinelStream, tokens)
	if err := s.Send(t.Context(), verdicts(1)); err != nil {
		t.Fatal(err)
	}
	if n != 2 || len(srv.requests()) != 2 {
		t.Errorf("%d tokens, %d requests", n, len(srv.requests()))
	}
}

func TestSecOps(t *testing.T) {
	srv := newServer(t, status(http.StatusOK))
	c, _ := testClient(t)
	s := newSecOps("secops", c, srv.address(t), "my-project", "eu", "01234567-89ab-cdef-0123-456789abcdef", fixedToken(c, "tok"))
	if err := s.Send(t.Context(), []verdict.Verdict{hostVerdict("h", 2), cloudVerdict("c")}); err != nil {
		t.Fatal(err)
	}
	r := srv.requests()[0]
	if r.path != "/v1/projects/my-project/locations/eu/instances/01234567-89ab-cdef-0123-456789abcdef/events:import" {
		t.Errorf("path %s", r.path)
	}
	var body struct {
		InlineSource struct {
			Events []struct {
				UDM struct {
					Metadata  map[string]string
					Principal struct {
						Hostname string
						IP       []string
						User     map[string]string
					}
					Target struct {
						Process struct {
							PID, CommandLine string
							File             map[string]string
						}
					}
					SecurityResult []struct {
						Severity        string
						RiskScore       float64
						DetectionFields []struct{ Key, Value string }
					}
				} `json:"udm"`
			}
		}
	}
	r.json(t, &body)
	if len(body.InlineSource.Events) != 2 {
		t.Fatalf("%s", r.body)
	}
	host, cloud := body.InlineSource.Events[0].UDM, body.InlineSource.Events[1].UDM
	for k, want := range map[string]string{
		"vendorName": "Syscadence", "productEventType": "agent_verdict", "productLogId": "h-r2",
		"eventType": "SCAN_PROCESS", "eventTimestamp": "2026-12-23T10:15:30Z",
	} {
		if host.Metadata[k] != want {
			t.Errorf("metadata.%s = %q, want %q", k, host.Metadata[k], want)
		}
	}
	if host.Target.Process.PID != "4120" || host.Principal.Hostname != "web-01" || host.SecurityResult[0].RiskScore != 86 || host.SecurityResult[0].Severity != "HIGH" {
		t.Errorf("host event %+v", host)
	}
	fields := map[string][]string{}
	for _, f := range host.SecurityResult[0].DetectionFields {
		if f.Value == "" {
			t.Errorf("empty value for %s", f.Key)
		}
		fields[f.Key] = append(fields[f.Key], f.Value)
	}
	if !slices.Equal(fields["class"], []string{"agentic-attack"}) || !slices.Equal(fields["signal"], []string{"agent.inline_shells", "offense.tool_fanout"}) {
		t.Errorf("detection fields %v", fields)
	}
	// Without a process, SCAN_PROCESS would be invalid and would sink the request.
	if cloud.Metadata["eventType"] != "GENERIC_EVENT" || !slices.Equal(cloud.Principal.IP, []string{"203.0.113.10"}) || cloud.SecurityResult[0].Severity != "CRITICAL" {
		t.Errorf("cloud event %+v", cloud)
	}
}

func TestUDMDropsMalformedAddresses(t *testing.T) {
	v := hostVerdict("h", 1)
	v.Host.IP = "not-an-ip"
	principal, ok := UDM(v)["principal"].(map[string]any)
	if !ok {
		t.Fatal("no principal")
	}
	if _, ok := principal["ip"]; ok {
		t.Error("a malformed address makes SecOps refuse the whole request")
	}
}

func TestGCPLogging(t *testing.T) {
	srv := newServer(t, status(http.StatusOK))
	c, _ := testClient(t)
	s := newGCPLogging("gcplogging", c, srv.address(t), "my-project", fixedToken(c, "tok"))
	old := cloudVerdict("old")
	old.EmittedAt = testTime.Add(-60 * 24 * time.Hour)
	if err := s.Send(t.Context(), []verdict.Verdict{hostVerdict("h", 2), old}); err != nil {
		t.Fatal(err)
	}
	r := srv.requests()[0]
	var body struct {
		LogName        string
		PartialSuccess bool
		Resource       struct{ Type string }
		Entries        []struct {
			Severity, InsertID, Timestamp string
			JSONPayload                   verdict.Verdict
		}
	}
	r.json(t, &body)
	if r.path != "/v2/entries:write" || body.LogName != "projects/my-project/logs/syscadence-verdicts" || !body.PartialSuccess || body.Resource.Type != "global" || len(body.Entries) != 2 {
		t.Fatalf("%s %s", r.path, r.body)
	}
	e := body.Entries[0]
	if e.Severity != "ERROR" || e.InsertID != "h-r2" || e.Timestamp != "2026-12-23T10:15:30Z" || e.JSONPayload.Score != 86 {
		t.Errorf("entry %+v", e)
	}
	if body.Entries[1].Timestamp != "" || body.Entries[1].Severity != "CRITICAL" {
		t.Errorf("an entry older than the retention period would not be stored: %+v", body.Entries[1])
	}
}

func TestGCPLoggingPartialFailure(t *testing.T) {
	srv := newServer(t, func(_ int, _ received, w http.ResponseWriter) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":{"code":400,"status":"INVALID_ARGUMENT","message":"some entries failed","details":[{"@type":"type.googleapis.com/google.logging.v2.WriteLogEntriesPartialErrors","logEntryErrors":{"2":{"code":13,"message":"later"},"0":{"code":3,"message":"bad entry"},"77":{"code":3},"x":{"code":3}}}]}}`))
	})
	c, _ := testClient(t)
	s := newGCPLogging("gcplogging", c, srv.address(t), "my-project", fixedToken(c, "tok"))
	err := s.Send(t.Context(), verdicts(4))
	var pe *PartialError
	if !errors.As(err, &pe) || len(pe.Items) != 2 || pe.Items[0].Index != 0 || pe.Items[1].Index != 2 {
		t.Fatalf("got %v", err)
	}
	if !errors.Is(pe.Items[0].Err, ErrRejected) || !errors.Is(pe.Items[1].Err, errItem) || len(srv.requests()) != 1 {
		t.Errorf("%v / %v after %d requests", pe.Items[0].Err, pe.Items[1].Err, len(srv.requests()))
	}
}

func newHub(t *testing.T, answer func(int, received, http.ResponseWriter)) (*securityHubSink, *fakeServer, *pauses) {
	srv := newServer(t, answer)
	c, p := testClient(t)
	keys := newCache(c.now, func(context.Context) (credential[awsKeys], error) {
		return credential[awsKeys]{value: docsKeys, expires: testTime.Add(time.Hour)}, nil
	})
	return newSecurityHub("securityhub", c, srv.address(t), "111122223333", "us-east-1", keys), srv, p
}

type hubBodyJSON struct{ Findings []map[string]any }

func TestSecurityHub(t *testing.T) {
	s, srv, _ := newHub(t, func(_ int, _ received, w http.ResponseWriter) {
		_, _ = w.Write([]byte(`{"FailedCount":0,"SuccessCount":1,"FailedFindings":[]}`))
	})
	in := append(verdicts(120), hostVerdict("vaa", 2), cloudVerdict("cloud"))
	if err := s.Send(t.Context(), in); err != nil {
		t.Fatal(err)
	}
	reqs := srv.requests()
	var a, b hubBodyJSON
	reqs[0].json(t, &a)
	reqs[1].json(t, &b)
	// 122 verdicts, one of them replaced by its second revision.
	if len(reqs) != 2 || len(a.Findings) != 100 || len(b.Findings) != 21 {
		t.Fatalf("%d requests, %d and %d findings", len(reqs), len(a.Findings), len(b.Findings))
	}
	if reqs[0].path != "/findings/import" || !strings.HasPrefix(reqs[0].header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20261223/us-east-1/securityhub/aws4_request") {
		t.Errorf("%s %s", reqs[0].path, reqs[0].header.Get("Authorization"))
	}
	seen := map[any]bool{}
	for _, f := range append(a.Findings, b.Findings...) {
		if seen[f["Id"]] {
			t.Errorf("finding %v is sent twice", f["Id"])
		}
		seen[f["Id"]] = true
	}
}

func TestASFF(t *testing.T) {
	required := []string{"AwsAccountId", "CreatedAt", "Description", "GeneratorId", "Id", "ProductArn", "Resources", "SchemaVersion", "Title", "UpdatedAt", "FindingProviderFields"}
	long := hostVerdict("long", 1)
	long.Title, long.Summary, long.Root.Exe = strings.Repeat("t", 900), strings.Repeat("s", 5000), "/"+strings.Repeat("p", 2000)
	for name, v := range map[string]verdict.Verdict{"host": hostVerdict("h", 1), "cloud": cloudVerdict("c"), "empty": {}, "long": long} {
		f := ASFF(v, "111122223333", "us-east-1")
		for _, k := range required {
			if f[k] == nil || f[k] == "" {
				t.Errorf("%s: %s is missing", name, k)
			}
		}
		for k, most := range map[string]int{"Title": 256, "Description": 1024, "Id": 512, "GeneratorId": 512} {
			if s, ok := f[k].(string); !ok || len([]rune(s)) > most || strings.TrimSpace(s) == "" {
				t.Errorf("%s: %s = %q", name, k, s)
			}
		}
		if _, ok := f["Severity"]; ok {
			t.Errorf("%s: Severity belongs under FindingProviderFields", name)
		}
		if fields, ok := f["ProductFields"].(map[string]string); !ok || len(fields) > 50 {
			t.Errorf("%s: product fields %v", name, f["ProductFields"])
		}
		if data, err := marshal(f); err != nil || len(data) > 240_000 {
			t.Errorf("%s: %d bytes, %v", name, len(data), err)
		}
	}
	host, cloud := ASFF(hostVerdict("h", 1), "111122223333", "us-east-1"), ASFF(cloudVerdict("c"), "111122223333", "cn-north-1")
	if host["Id"] != ASFF(hostVerdict("h", 2), "111122223333", "us-east-1")["Id"] {
		t.Error("a new revision must update the finding, so the Id must stay")
	}
	resource := func(f map[string]any) map[string]any {
		rs, ok := f["Resources"].([]map[string]any)
		if !ok || len(rs) == 0 {
			t.Fatal("no resources")
		}
		return rs[0]
	}
	if r := resource(host); r["Type"] != "AwsEc2Instance" || r["Id"] != "arn:aws:ec2:us-east-1:111122223333:instance/i-0123456789abcdef0" {
		t.Errorf("host resource %v", r)
	}
	if r := resource(cloud); r["Type"] != "AwsIamAccessKey" || r["Id"] != "AWS::IAM::AccessKey:AKIAIOSFODNN7EXAMPLE" || r["Partition"] != "aws-cn" {
		t.Errorf("cloud resource %v", r)
	}
}

func TestSecurityHubPartialFailure(t *testing.T) {
	s, _, _ := newHub(t, func(_ int, r received, w http.ResponseWriter) {
		var b hubBodyJSON
		r.json(t, &b)
		_ = json.NewEncoder(w).Encode(map[string]any{"FailedCount": 2, "SuccessCount": 1, "FailedFindings": []map[string]any{
			{"Id": b.Findings[0]["Id"], "ErrorCode": "InvalidInput", "ErrorMessage": "bad field"},
			{"Id": b.Findings[2]["Id"], "ErrorCode": "InternalFailure", "ErrorMessage": "later"},
			{"Id": "unknown", "ErrorCode": "InvalidInput"},
		}})
	})
	// The first verdict is an older revision, so positions differ from the request.
	in := []verdict.Verdict{hostVerdict("a", 1), hostVerdict("a", 2), hostVerdict("b", 1), hostVerdict("c", 1)}
	err := s.Send(t.Context(), in)
	var pe *PartialError
	if !errors.As(err, &pe) || len(pe.Items) != 2 || pe.Items[0].Index != 1 || pe.Items[1].Index != 3 || pe.Total != 4 {
		t.Fatalf("got %+v", err)
	}
	if !errors.Is(pe.Items[0].Err, ErrRejected) || errors.Is(pe.Items[1].Err, ErrRejected) {
		t.Errorf("%v / %v", pe.Items[0].Err, pe.Items[1].Err)
	}
}

func TestSecurityHubUnexplainedFailure(t *testing.T) {
	for _, body := range []string{`{"FailedCount":3,"FailedFindings":[]}`, `<html>`, ``} {
		s, _, _ := newHub(t, func(_ int, _ received, w http.ResponseWriter) { _, _ = w.Write([]byte(body)) })
		if err := s.Send(t.Context(), verdicts(3)); err == nil || errors.Is(err, ErrRejected) {
			t.Errorf("%q: got %v, want an error that leads to another attempt", body, err)
		}
	}
}

// A 400 can mean throttling, an expired session or a bad finding. Only the last
// one is a reason to give up a verdict.
func TestSecurityHubMeaningsOf400(t *testing.T) {
	for _, tc := range []struct {
		code     string
		requests int
		rejected bool
	}{
		{"ThrottlingException", 4, false},
		{"ExpiredTokenException", 1, false},
		{"InvalidSignatureException", 1, false},
		{"InvalidInputException", 1, true},
	} {
		s, srv, _ := newHub(t, func(_ int, _ received, w http.ResponseWriter) {
			w.Header().Set("X-Amzn-Errortype", tc.code+":http://example.com/")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"Message":"no"}`))
		})
		err := s.Send(t.Context(), verdicts(1))
		if errors.Is(err, ErrRejected) != tc.rejected || err == nil || len(srv.requests()) != tc.requests {
			t.Errorf("%s: %v after %d requests", tc.code, err, len(srv.requests()))
		}
	}
}

func FuzzReceiverAnswers(f *testing.F) {
	f.Add([]byte(`{"FailedCount":1,"FailedFindings":[{"Id":"a","ErrorCode":"InvalidInput"}]}`))
	f.Add([]byte(`{"error":{"message":"x","details":[{"logEntryErrors":{"-1":{"code":3}}}]}}`))
	f.Add([]byte(`{"access_token":"a","expires_in":"-5","expires_on":9e99}`))
	f.Add([]byte(`{"AccessKeyId":"a","SecretAccessKey":"b","Expiration":"never"}`))
	s := &securityHubSink{name: "securityhub"}
	c := &chunk{index: []int{0}}
	f.Fuzz(func(t *testing.T, body []byte) {
		_ = s.failures(c, []string{"a"}, body)
		_ = partialEntries("gcplogging", 1, body)
		_ = googleDetail(body) + entraDetail(body) + oauthDetail(body) + awsDetail(body)
		_ = judgeAWS(&StatusError{Code: 400}, http.Header{}, body)
		_, _ = parseToken("x", body, testTime)
		_, _ = parseAWSKeys("x", body, testTime)
		_, _ = parseServiceAccount(body)
	})
}
