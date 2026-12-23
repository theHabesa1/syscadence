package cloudtrail

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/theHabesa1/syscadence/internal/event"
)

const secretRead = `{"eventVersion":"1.11","userIdentity":{"type":"IAMUser","principalId":"AIDAEXAMPLE","arn":"arn:aws:iam::111122223333:user/ci-deploy","accountId":"111122223333","accessKeyId":"AKIAIOSFODNN7EXAMPLE","userName":"ci-deploy"},"eventTime":"2026-12-23T10:00:05Z","eventSource":"secretsmanager.amazonaws.com","eventName":"GetSecretValue","awsRegion":"us-east-1","sourceIPAddress":"203.0.113.10","userAgent":"aws-cli/2.15.0","requestParameters":{"secretId":"prod/db","versionStage":"DO-NOT-COPY"},"responseElements":null,"eventID":"e-1","readOnly":true,"eventType":"AwsApiCall","managementEvent":true,"recipientAccountId":"111122223333","eventCategory":"Management"}`

func decodeOne(t *testing.T, line string) event.Event {
	t.Helper()
	evs, err := New().Decode([]byte(line))
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if len(evs) != 1 {
		t.Fatalf("got %d events, want 1", len(evs))
	}
	if err := evs[0].Validate(); err != nil {
		t.Fatalf("invalid event: %v", err)
	}
	return evs[0]
}

func TestDecodeFields(t *testing.T) {
	ev := decodeOne(t, secretRead)
	if want := time.Date(2026, 12, 23, 10, 0, 5, 0, time.UTC); !ev.Time.Equal(want) {
		t.Errorf("time = %v, want %v", ev.Time, want)
	}
	if ev.Sensor != "cloudtrail" || ev.Kind != event.KindCloudAPI {
		t.Errorf("sensor, kind = %q, %q", ev.Sensor, ev.Kind)
	}
	if ev.Cloud.ReadOnly == nil || !*ev.Cloud.ReadOnly {
		t.Error("read_only should be true")
	}
	got := *ev.Cloud
	got.ReadOnly = nil
	want := event.Cloud{
		Provider: "aws", Account: "111122223333", Region: "us-east-1",
		Principal:  "arn:aws:iam::111122223333:user/ci-deploy",
		Credential: "AKIAIOSFODNN7EXAMPLE", SourceIP: "203.0.113.10",
		UserAgent: "aws-cli/2.15.0", Service: "secretsmanager.amazonaws.com",
		Action: "GetSecretValue", Resource: "prod/db", EventID: "e-1",
	}
	if got != want {
		t.Errorf("cloud = %+v\nwant    %+v", got, want)
	}
	if out, _ := json.Marshal(ev); strings.Contains(string(out), "DO-NOT-COPY") {
		t.Error("a request parameter outside the allow list reached the event")
	}
}

func TestDecodeShapes(t *testing.T) {
	for name, tc := range map[string]struct {
		line string
		want int
	}{
		"bare":         {secretRead, 1},
		"eventbridge":  {`{"version":"0","id":"x","detail-type":"AWS API Call via CloudTrail","source":"aws.secretsmanager","detail":` + secretRead + `}`, 1},
		"other bus":    {`{"version":"0","detail-type":"EC2 Instance State-change Notification","source":"aws.ec2","detail":{"state":"pending"}}`, 0},
		"file":         {`{"Records":[` + secretRead + `,` + secretRead + `]}`, 2},
		"empty file":   {`{"Records":[]}`, 0},
		"one bad":      {`{"Records":[{"eventName":1},` + secretRead + `]}`, 1},
		"serviceevent": {strings.Replace(secretRead, "AwsApiCall", "AwsServiceEvent", 1), 0},
		"insight":      {`{"eventType":"AwsCloudTrailInsight","insightDetails":{}}`, 0},
	} {
		t.Run(name, func(t *testing.T) {
			evs, err := New().Decode([]byte(tc.line))
			if err != nil {
				t.Fatal(err)
			}
			if len(evs) != tc.want {
				t.Fatalf("got %d events, want %d", len(evs), tc.want)
			}
		})
	}
}

func TestDecodeIdentity(t *testing.T) {
	base := func(identity, extra string) string {
		return fmt.Sprintf(`{"userIdentity":%s,"eventTime":"2026-12-23T10:00:05Z","eventSource":"s3.amazonaws.com","eventName":"ListBuckets","eventType":"AwsApiCall","recipientAccountId":"444455556666"%s}`, identity, extra)
	}
	for name, tc := range map[string]struct {
		line  string
		check func(c *event.Cloud) error
	}{
		"role session keeps the session arn": {
			base(`{"type":"AssumedRole","arn":"arn:aws:sts::111122223333:assumed-role/Audit/s1","accountId":"111122223333","accessKeyId":"ASIAEXAMPLE","sessionContext":{"sessionIssuer":{"arn":"arn:aws:iam::111122223333:role/Audit"}}}`, ""),
			func(c *event.Cloud) error {
				if c.Principal != "arn:aws:sts::111122223333:assumed-role/Audit/s1" || c.Account != "111122223333" {
					return fmt.Errorf("principal %q account %q", c.Principal, c.Account)
				}
				return nil
			},
		},
		"bearer token": {
			base(`{"type":"IdentityCenterUser","onBehalfOf":{"userId":"u-1"},"credentialId":"cred-1"}`, ""),
			func(c *event.Cloud) error {
				if c.Principal != "u-1" || c.Credential != "cred-1" || c.Account != "444455556666" {
					return fmt.Errorf("%+v", *c)
				}
				return nil
			},
		},
		"invokedBy means a service called": {
			base(`{"type":"AssumedRole","arn":"arn:x","invokedBy":"cloudformation.amazonaws.com"}`, ""),
			wantByService(true),
		},
		"service dns name as source": {
			base(`{"type":"AssumedRole","arn":"arn:x"}`, `,"sourceIPAddress":"athena.amazonaws.com"`),
			wantByService(true),
		},
		"aws internal as source": {
			base(`{"type":"AssumedRole","arn":"arn:x"}`, `,"sourceIPAddress":"AWS Internal"`),
			wantByService(true),
		},
		"caller chosen user agent never excludes": {
			base(`{"type":"IAMUser","arn":"arn:x"}`, `,"sourceIPAddress":"203.0.113.9","userAgent":"cloudformation.amazonaws.com"`),
			wantByService(false),
		},
		"ipv6 source": {
			base(`{"type":"IAMUser","arn":"arn:x"}`, `,"sourceIPAddress":"2001:db8::1"`),
			wantByService(false),
		},
		"shared id wins, so both copies collapse": {
			base(`{"type":"IAMUser","arn":"arn:x"}`, `,"eventID":"own","sharedEventID":"shared"`),
			func(c *event.Cloud) error {
				if c.EventID != "shared" {
					return fmt.Errorf("event id %q", c.EventID)
				}
				return nil
			},
		},
		"resource arn from the resources list": {
			base(`{"type":"IAMUser","arn":"arn:x"}`, `,"resources":[{"accountId":"1"},{"ARN":"arn:aws:s3:::b"}]`),
			func(c *event.Cloud) error {
				if c.Resource != "arn:aws:s3:::b" {
					return fmt.Errorf("resource %q", c.Resource)
				}
				return nil
			},
		},
		"readOnly unknown stays nil": {
			base(`{"type":"IAMUser","arn":"arn:x"}`, ""),
			func(c *event.Cloud) error {
				if c.ReadOnly != nil {
					return errors.New("read_only should be unknown")
				}
				return nil
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			if err := tc.check(decodeOne(t, tc.line).Cloud); err != nil {
				t.Error(err)
			}
		})
	}
}

func wantByService(want bool) func(*event.Cloud) error {
	return func(c *event.Cloud) error {
		if c.ByService != want {
			return fmt.Errorf("by_service = %v, want %v", c.ByService, want)
		}
		return nil
	}
}

var malformed = []string{
	``, `{`, `null`, `[]`, `"x"`, `1`, `{}`, `{"Records":{}}`, `{"Records":[1,"x",null,{}]}`,
	`{"detail-type":"AWS API Call via CloudTrail"}`,
	`{"detail-type":"AWS API Call via CloudTrail","detail":null}`,
	`{"detail-type":"AWS API Call via CloudTrail","detail":[1]}`,
	`{"eventSource":"s3.amazonaws.com","eventName":"ListBuckets"}`,
	`{"eventSource":"s3.amazonaws.com","eventName":"ListBuckets","eventTime":"yesterday"}`,
	`{"eventSource":"s3.amazonaws.com","eventName":"ListBuckets","eventTime":"2026-12-23T10:00:05Z","userIdentity":"x"}`,
	`{"eventSource":"s3.amazonaws.com","eventName":"ListBuckets","eventTime":"2026-12-23T10:00:05Z","readOnly":7}`,
	`{"eventName":` + strings.Repeat(`[`, 20000) + strings.Repeat(`]`, 20000) + `}`,
}

func TestDecodeMalformed(t *testing.T) {
	for i, line := range malformed {
		evs, err := New().Decode([]byte(line))
		if err == nil || len(evs) != 0 {
			t.Errorf("case %d: got %d events, err %v; want an error", i, len(evs), err)
		}
	}
}

func TestDecodeOddParametersKeepTheEvent(t *testing.T) {
	for _, params := range []string{`"text"`, `[1]`, `{"secretId":{"a":1}}`, `null`, `{}`} {
		line := strings.Replace(secretRead, `{"secretId":"prod/db","versionStage":"DO-NOT-COPY"}`, params, 1)
		if ev := decodeOne(t, line); ev.Cloud.Resource != "" {
			t.Errorf("params %s: resource = %q, want none", params, ev.Cloud.Resource)
		}
	}
}

func TestDecodeBoundsFields(t *testing.T) {
	line := strings.Replace(secretRead, "aws-cli/2.15.0", strings.Repeat("é", 5000), 1)
	line = strings.Replace(line, "prod/db", strings.Repeat("a", 5000), 1)
	c := decodeOne(t, line).Cloud
	if len(c.UserAgent) > maxField || len(c.Resource) > maxResource {
		t.Errorf("lengths %d and %d exceed the limits", len(c.UserAgent), len(c.Resource))
	}
}

func TestReadFile(t *testing.T) {
	read := func(in string) (events, bad int, err error) {
		err = ReadFile(context.Background(), strings.NewReader(in),
			func(event.Event) { events++ }, func(int, error) { bad++ })
		return events, bad, err
	}
	if n, bad, err := read(`{"note":{"a":[1]},"Records":[` + secretRead + `,{"eventName":""},` + secretRead + `]}`); n != 2 || bad != 1 || err != nil {
		t.Errorf("got %d events, %d bad, %v; want 2, 1, nil", n, bad, err)
	}
	for _, in := range []string{``, `[]`, `{}`, `{"Records":1}`, `{"Records":[` + secretRead, `{"Records":[` + secretRead + `,{]}`} {
		if _, _, err := read(in); err == nil {
			t.Errorf("ReadFile(%.30q) should fail", in)
		}
	}
}

// endless yields an unterminated string for as long as it is read.
type endless struct{ started bool }

func (e *endless) Read(p []byte) (int, error) {
	if !e.started {
		e.started = true
		return copy(p, `{"Records":[{"eventName":"`), nil
	}
	for i := range p {
		p[i] = 'a'
	}
	return len(p), nil
}

func TestReadFileBoundsOneRecord(t *testing.T) {
	err := ReadFile(context.Background(), &endless{}, func(event.Event) {}, nil)
	if !errors.Is(err, errRecordTooLong) {
		t.Fatalf("err = %v, want errRecordTooLong", err)
	}
}

func TestReadFileStopsWhenCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := ReadFile(ctx, strings.NewReader(`{"Records":[`+secretRead+`]}`), func(event.Event) {}, nil)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
}

func FuzzDecode(f *testing.F) {
	f.Add([]byte(secretRead))
	f.Add([]byte(`{"Records":[` + secretRead + `]}`))
	for _, m := range malformed[:len(malformed)-1] {
		f.Add([]byte(m))
	}
	f.Fuzz(func(t *testing.T, line []byte) {
		evs, err := New().Decode(line)
		if err != nil && len(evs) != 0 {
			t.Error("events returned together with an error")
		}
		for _, ev := range evs {
			if err := ev.Validate(); err != nil {
				t.Errorf("invalid event: %v", err)
			}
		}
		_ = ReadFile(context.Background(), io.LimitReader(strings.NewReader(string(line)), 1<<20), func(event.Event) {}, nil)
	})
}
