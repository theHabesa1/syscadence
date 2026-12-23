package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/theHabesa1/syscadence/internal/cloud"
	"github.com/theHabesa1/syscadence/internal/verdict"
)

var start = time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)

// attack is a synthetic session on a stolen key: seconds after the start,
// service, action, error code, resource parameter.
var attack = []struct {
	at                    int
	service, action, code string
	params                string
}{
	{0, "sts", "GetCallerIdentity", "", ""},
	{7, "iam", "ListUsers", "AccessDenied", ""},
	{18, "iam", "ListAttachedUserPolicies", "AccessDenied", ""},
	{18, "s3", "ListBuckets", "", ""},
	{24, "ec2", "DescribeInstances", "Client.UnauthorizedOperation", ""},
	{25, "ec2", "RunInstances", "Client.DryRunOperation", ""},
	{48, "ec2", "DescribeSecurityGroups", "Client.UnauthorizedOperation", ""},
	{57, "lambda", "ListFunctions20150331", "", ""},
	{57, "rds", "DescribeDBInstances", "AccessDenied", ""},
	{71, "dynamodb", "ListTables", "", ""},
	{71, "sns", "ListTopics", "", ""},
	{72, "sqs", "ListQueues", "", ""},
	{80, "kms", "ListKeys", "AccessDeniedException", ""},
	{97, "kms", "ListAliases", "", ""},
	{102, "logs", "DescribeLogGroups", "", ""},
	{114, "secretsmanager", "ListSecrets", "", ""},
	{124, "secretsmanager", "GetSecretValue", "", `{"secretId":"prod/db"}`},
	{124, "secretsmanager", "GetSecretValue", "", `{"secretId":"prod/stripe"}`},
	{125, "secretsmanager", "GetSecretValue", "", `{"secretId":"prod/jwt"}`},
	{138, "ssm", "GetParameter", "", `{"name":"/app/token"}`},
	{139, "ssm", "GetParameter", "", `{"name":"/app/dsn"}`},
	{157, "iam", "GetUser", "AccessDenied", ""},
	{165, "iam", "CreateAccessKey", "", `{"userName":"ci-deploy"}`},
}

// message is an SQS message body: the EventBridge envelope of one record.
func message(i int, service, action, code, params string, at time.Time) string {
	if params == "" {
		params = "null"
	}
	return fmt.Sprintf(`{"version":"0","id":"x","detail-type":"AWS API Call via CloudTrail","source":"aws.%[2]s","detail":{"eventVersion":"1.11",`+
		`"userIdentity":{"type":"IAMUser","arn":"arn:aws:iam::111122223333:user/ci-deploy","accountId":"111122223333","accessKeyId":"AKIAIOSFODNN7EXAMPLE"},`+
		`"eventTime":%[6]q,"eventSource":"%[2]s.amazonaws.com","eventName":%[3]q,"awsRegion":"us-east-1","sourceIPAddress":"203.0.113.10",`+
		`"userAgent":"aws-cli/2.17.0","errorCode":%[4]q,"requestParameters":%[5]s,"eventID":"id-%04[1]d","eventType":"AwsApiCall"}}`,
		i, service, action, code, params, at.Format(time.RFC3339))
}

func batch(from, to int) []byte {
	type rec struct {
		MessageID string `json:"messageId"`
		Body      string `json:"body"`
	}
	var in struct{ Records []rec }
	for i := from; i < min(to, len(attack)); i++ {
		a := attack[i]
		in.Records = append(in.Records, rec{fmt.Sprintf("m-%d", i), message(i, a.service, a.action, a.code, a.params, start.Add(time.Duration(a.at)*time.Second))})
	}
	out, _ := json.Marshal(in)
	return out
}

// deliverBatch calls the function as SQS does and returns the failed messages.
func deliverBatch(t *testing.T, c *correlator, payload []byte) []batchFailure {
	t.Helper()
	out, err := c.handle(context.Background(), payload)
	if err != nil {
		t.Fatalf("handle: %v", err)
	}
	return out.(batchResponse).Failures
}

// revisions checks that no revision of a finding was sent twice.
func revisions(t *testing.T, f *fakeAWS) (attacks int) {
	t.Helper()
	seen := map[string]bool{}
	for _, x := range f.findings {
		fields := x["ProductFields"].(map[string]any)
		k := fmt.Sprint(x["Id"], " r", fields["syscadence/revision"])
		if seen[k] {
			t.Errorf("finding %s was sent twice", k)
		}
		seen[k] = true
		if fields["syscadence/class"] == string(verdict.AgenticAttack) {
			attacks++
		}
	}
	return attacks
}

func TestAttackIsReportedOnceDespiteRedelivery(t *testing.T) {
	f, srv := newFake(t)
	c := newCorrelator(srv, io.Discard)
	for from := 0; from < len(attack); from += 4 {
		for range 3 { // SQS may deliver a batch more than once
			if bad := deliverBatch(t, c, batch(from, from+4)); len(bad) > 0 {
				t.Fatalf("failed messages: %v", bad)
			}
		}
	}
	if f.events() != len(attack) {
		t.Errorf("%d events stored, want %d", f.events(), len(attack))
	}
	if revisions(t, f) == 0 {
		t.Fatal("the attack was not reported to Security Hub")
	}
	if len(f.messages) == 0 || len(f.messages) > len(f.findings) {
		t.Errorf("%d messages for %d findings", len(f.messages), len(f.findings))
	}
	ids := map[any]bool{}
	for _, x := range f.findings {
		if x["ProductFields"].(map[string]any)["syscadence/class"] == string(verdict.AgenticAttack) {
			ids[x["Id"]] = true
		}
	}
	if len(ids) != 1 {
		t.Errorf("%d finding ids for one attack", len(ids))
	}
	for k, it := range f.items {
		if it["expires_at"].N == "" {
			t.Errorf("item %q never expires", k)
		}
	}
}

func TestConcurrentFunctionsReportOnce(t *testing.T) {
	f, srv := newFake(t)
	var wg sync.WaitGroup
	for range 6 {
		wg.Go(func() {
			c := newCorrelator(srv, io.Discard)
			c.pause = func(ctx context.Context, d time.Duration) error { return pause(ctx, d/10) }
			for try := 0; try < 10; try++ { // SQS delivers failed messages again
				out, err := c.handle(context.Background(), batch(0, len(attack)))
				if err != nil {
					t.Error(err)
					return
				}
				if len(out.(batchResponse).Failures) == 0 {
					return
				}
			}
			t.Error("the batch never finished")
		})
	}
	wg.Wait()
	if n := revisions(t, f); n != 1 {
		t.Errorf("the attack was reported %d times", n)
	}
	if len(f.messages) != 1 {
		t.Errorf("%d messages, want 1", len(f.messages))
	}
}

func TestVerdictWaitsWhileAReceiverIsDown(t *testing.T) {
	f, srv := newFake(t)
	c := newCorrelator(srv, io.Discard)
	f.fail["sns"] = &apiError{status: 403, code: "AuthorizationError"}
	bad := deliverBatch(t, c, batch(0, len(attack)))
	if len(bad) != len(attack) {
		t.Fatalf("%d messages failed, want all %d: the verdict is not delivered", len(bad), len(attack))
	}
	found := len(f.findings)
	if found == 0 {
		t.Error("Security Hub should have the finding")
	}
	delete(f.fail, "sns")
	if bad := deliverBatch(t, c, batch(0, len(attack))); len(bad) > 0 {
		t.Fatalf("still failing: %v", bad)
	}
	if len(f.messages) != 1 {
		t.Errorf("%d messages after the repair, want 1", len(f.messages))
	}
	if len(f.findings) != found {
		t.Error("the receiver that had the verdict got it again")
	}
}

func TestWaitingVerdictsDoNotPileUp(t *testing.T) {
	f, srv := newFake(t)
	c := newCorrelator(srv, io.Discard)
	f.fail["sns"] = &apiError{status: 403, code: "AuthorizationError"}
	for from := range attack { // one call at a time gives the most revisions
		deliverBatch(t, c, batch(from, from+1))
	}
	latest := map[any]any{}
	for _, x := range f.findings {
		latest[x["Id"]] = x["ProductFields"].(map[string]any)["syscadence/revision"]
	}
	if len(f.findings) <= len(latest) {
		t.Fatal("the test needs a finding with several revisions")
	}
	delete(f.fail, "sns")
	if bad := deliverBatch(t, c, batch(0, len(attack))); len(bad) > 0 {
		t.Fatalf("failed: %v", bad)
	}
	if len(f.messages) != len(latest) {
		t.Errorf("%d messages for %d verdicts", len(f.messages), len(latest))
	}
	for _, m := range f.messages {
		var v verdict.Verdict
		if err := json.Unmarshal([]byte(m.Get("Message")), &v); err != nil {
			t.Fatal(err)
		}
		id := "syscadence/us-east-1/111122223333/" + v.ID
		if fmt.Sprint(latest[id]) != fmt.Sprint(v.Revision) {
			t.Errorf("revision %d was sent, the newest is %v", v.Revision, latest[id])
		}
	}
}

func TestVerdictSurvivesACrashedFunction(t *testing.T) {
	f, srv := newFake(t)
	now := start.Add(10 * time.Minute)
	crashed := newCorrelator(srv, io.Discard)
	crashed.now = func() time.Time { return now }
	// The function stores the verdict and is stopped before it sends it.
	puts := 0
	f.before = func(op string) {
		if op == "securityhub" || op == "sns" {
			f.mu.Lock()
			f.fail[op] = &apiError{status: 403, code: "Stopped"}
			f.fail["PutItem"] = &apiError{status: 400, code: "Stopped"}
			f.mu.Unlock()
			puts++
		}
	}
	deliverBatch(t, crashed, batch(0, len(attack)))
	if puts == 0 {
		t.Fatal("nothing was to be sent")
	}
	f.before = nil
	clear(f.fail)

	next := newCorrelator(srv, io.Discard)
	next.now = func() time.Time { return now.Add(10 * time.Second) }
	if bad := deliverBatch(t, next, batch(0, len(attack))); len(bad) == 0 {
		t.Error("the lease of the stopped function was ignored")
	}
	if len(f.messages) > 0 {
		t.Error("sent while the lease was held")
	}
	next.now = func() time.Time { return now.Add(leaseTime + time.Second) }
	if bad := deliverBatch(t, next, batch(0, len(attack))); len(bad) > 0 {
		t.Fatalf("failed: %v", bad)
	}
	if len(f.messages) != 1 || revisions(t, f) != 1 {
		t.Errorf("%d messages, %d findings", len(f.messages), len(f.findings))
	}
}

func TestRejectedVerdictDoesNotBlockTheSession(t *testing.T) {
	f, srv := newFake(t)
	var log bytes.Buffer
	c := newCorrelator(srv, &log)
	f.fail["securityhub"] = &apiError{status: 400, code: "InvalidInputException"}
	if bad := deliverBatch(t, c, batch(0, len(attack))); len(bad) > 0 {
		t.Errorf("failed: %v", bad)
	}
	if len(f.messages) != 1 {
		t.Errorf("%d messages, want 1", len(f.messages))
	}
	if !strings.Contains(log.String(), "rejected") {
		t.Error("the rejection was not logged")
	}
}

func TestPoisonMessageFailsAlone(t *testing.T) {
	f, srv := newFake(t)
	var log bytes.Buffer
	c := newCorrelator(srv, &log)
	good := message(1, "s3", "ListBuckets", "", "", start)
	in, _ := json.Marshal(map[string]any{"Records": []map[string]string{
		{"messageId": "bad", "body": `{"detail-type":"AWS API Call via CloudTrail","detail":{"eventName":"password=hunter2"}}`},
		{"messageId": "good", "body": good},
		{"messageId": "other", "body": `{"detail-type":"EC2 Instance State-change Notification","detail":{}}`},
	}})
	bad := deliverBatch(t, c, in)
	if len(bad) != 1 || bad[0].ID != "bad" {
		t.Errorf("failures = %v", bad)
	}
	if f.events() != 1 {
		t.Errorf("%d events stored", f.events())
	}
	if strings.Contains(log.String(), "hunter2") {
		t.Error("the log repeats the message")
	}
	if _, err := c.handle(context.Background(), []byte("{")); err == nil {
		t.Error("broken JSON was accepted")
	}
}

func TestStoreFailureKeepsTheMessage(t *testing.T) {
	f, srv := newFake(t)
	var log bytes.Buffer
	c := newCorrelator(srv, &log)
	f.fail["PutItem"] = &apiError{status: 400, code: "ProvisionedThroughputExceededException"}
	if bad := deliverBatch(t, c, batch(0, 2)); len(bad) != 2 {
		t.Errorf("failures = %v", bad)
	}
	if f.hits["PutItem"] != 8 {
		t.Errorf("%d attempts for two events, want 8", f.hits["PutItem"])
	}
	if strings.Contains(log.String(), "must not be logged") || strings.Contains(log.String(), "AKIA") {
		t.Errorf("the log holds too much: %s", log.String())
	}
}

func TestAllowedPrincipalIsNotStored(t *testing.T) {
	f, srv := newFake(t)
	c := newCorrelator(srv, io.Discard)
	cfg := cloud.DefaultConfig()
	cfg.AllowPrincipals = []cloud.AllowRule{{Pattern: `arn:aws:iam::111122223333:user/ci-deploy`, Reason: "test"}}
	c.cfg, c.filter = cfg, cloud.New(cfg)
	deliverBatch(t, c, batch(0, len(attack)))
	if len(f.items) > 0 {
		t.Errorf("%d items", len(f.items))
	}
}

func TestQueryStopsAtTheLimit(t *testing.T) {
	f, srv := newFake(t)
	c := newCorrelator(srv, io.Discard)
	deliverBatch(t, c, batch(0, len(attack)))
	f.page = 3
	c.store.limit = 10
	events, err := c.store.events(context.Background(), "aws|AKIAIOSFODNN7EXAMPLE", start)
	if err != nil || len(events) != 10 {
		t.Fatalf("%d events, %v", len(events), err)
	}
	if events[0].Cloud.Action != "CreateAccessKey" {
		t.Errorf("newest event is %s", events[0].Cloud.Action)
	}
	c.store.limit = 1000
	if events, _ = c.store.events(context.Background(), "aws|AKIAIOSFODNN7EXAMPLE", start.Add(100*time.Second)); len(events) != 9 {
		t.Errorf("%d events in the shorter window, want 9", len(events))
	}
}

func TestFindingFormat(t *testing.T) {
	f, srv := newFake(t)
	c := newCorrelator(srv, io.Discard)
	deliverBatch(t, c, batch(0, len(attack)))
	if len(f.findings) == 0 {
		t.Fatal("no finding")
	}
	x := f.findings[len(f.findings)-1]
	for _, name := range []string{"SchemaVersion", "Id", "ProductArn", "GeneratorId", "AwsAccountId", "CreatedAt", "UpdatedAt", "Title", "Description", "Resources", "FindingProviderFields"} {
		if x[name] == nil || x[name] == "" {
			t.Errorf("%s is missing", name)
		}
	}
	if x["ProductArn"] != "arn:aws:securityhub:us-east-1:111122223333:product/111122223333/default" {
		t.Errorf("ProductArn = %v", x["ProductArn"])
	}
	severity := x["FindingProviderFields"].(map[string]any)["Severity"].(map[string]any)
	if severity["Label"] != "HIGH" {
		t.Errorf("severity = %v", severity)
	}
	resource := x["Resources"].([]any)[0].(map[string]any)
	if resource["Type"] != "AwsIamAccessKey" || resource["Id"] != "AWS::IAM::AccessKey:AKIAIOSFODNN7EXAMPLE" {
		t.Errorf("resource = %v", resource)
	}
	if n := len(x["ProductFields"].(map[string]any)); n > 50 {
		t.Errorf("%d product fields, the limit is 50", n)
	}
	m := f.messages[len(f.messages)-1]
	var v verdict.Verdict
	if err := json.Unmarshal([]byte(m.Get("Message")), &v); err != nil || v.Class != verdict.AgenticAttack {
		t.Errorf("message = %v %s", err, v.Class)
	}
	if s := m.Get("Subject"); !strings.HasPrefix(s, "HIGH: ") || len(s) > 99 {
		t.Errorf("subject = %q", s)
	}
}

func TestSubjectIsClean(t *testing.T) {
	s := subject(verdict.Verdict{Severity: verdict.High, Title: "a\r\nBcc: x\u00e9" + strings.Repeat("y", 200)})
	if strings.ContainsAny(s, "\r\n") || len(s) > 99 {
		t.Errorf("%q", s)
	}
}

func TestReceivers(t *testing.T) {
	d := &deliverer{topic: "t", securityHub: true, notifyFrom: verdict.Medium}
	if to := d.receivers(verdict.Verdict{Severity: verdict.Informational}); len(to) != 1 || to[0] != toSecurityHub {
		t.Errorf("informational goes to %v", to)
	}
	if to := d.receivers(verdict.Verdict{Severity: verdict.High}); len(to) != 2 {
		t.Errorf("high goes to %v", to)
	}
}

func TestErrorCode(t *testing.T) {
	for body, want := range map[string]string{
		`{"__type":"com.amazonaws.dynamodb.v20120810#ThrottlingException"}`:           "ThrottlingException",
		`<ErrorResponse><Error><Code>InvalidParameter</Code></Error></ErrorResponse>`: "InvalidParameter",
		`{"Code":"InvalidAccessException"}`:                                           "InvalidAccessException",
		`not json`:                                                                    "",
		"{\"__type\":\"a b\\n<script>\"}":                                             "abscript",
	} {
		if got := errorCode(http.Header{}, []byte(body)); got != want {
			t.Errorf("%s = %q, want %q", body, got, want)
		}
	}
	if got := errorCode(http.Header{"X-Amzn-Errortype": {"AccessDeniedException:http://x"}}, nil); got != "AccessDeniedException" {
		t.Error(got)
	}
}
