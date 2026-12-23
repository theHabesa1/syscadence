package gcpaudit

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/theHabesa1/syscadence/internal/event"
)

const secretAccess = `{"insertId":"i-1","logName":"projects/example-project/logs/cloudaudit.googleapis.com%2Fdata_access","timestamp":"2026-12-23T10:00:05.123456Z","receiveTimestamp":"2026-12-23T10:00:06Z","severity":"INFO","resource":{"type":"audited_resource","labels":{"project_id":"example-project","service":"secretmanager.googleapis.com"}},"protoPayload":{"@type":"type.googleapis.com/google.cloud.audit.AuditLog","status":{},"authenticationInfo":{"principalEmail":"app@example-project.iam.gserviceaccount.com","serviceAccountKeyName":"//iam.googleapis.com/projects/example-project/serviceAccounts/app@example-project.iam.gserviceaccount.com/keys/0123456789abcdef"},"requestMetadata":{"callerIp":"203.0.113.10","callerSuppliedUserAgent":"google-cloud-sdk gcloud/500.0.0"},"serviceName":"secretmanager.googleapis.com","methodName":"google.cloud.secretmanager.v1.SecretManagerService.AccessSecretVersion","authorizationInfo":[{"permission":"secretmanager.versions.access","granted":true,"permissionType":"DATA_READ"}],"resourceName":"projects/1/secrets/db/versions/1","request":{"note":"DO-NOT-COPY"}}}`

func decode(t *testing.T, line string) []event.Event {
	t.Helper()
	evs, err := New().Decode([]byte(line))
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	for _, ev := range evs {
		if err := ev.Validate(); err != nil {
			t.Fatalf("invalid event: %v", err)
		}
	}
	return evs
}

func TestDecodeFields(t *testing.T) {
	evs := decode(t, secretAccess)
	if len(evs) != 1 {
		t.Fatalf("got %d events, want 1", len(evs))
	}
	ev := evs[0]
	if want := time.Date(2026, 12, 23, 10, 0, 5, 123456000, time.UTC); !ev.Time.Equal(want) {
		t.Errorf("time = %v, want %v", ev.Time, want)
	}
	if ev.Cloud.ReadOnly == nil || !*ev.Cloud.ReadOnly {
		t.Error("DATA_READ should be read only")
	}
	got := *ev.Cloud
	got.ReadOnly = nil
	want := event.Cloud{
		Provider: "gcp", Account: "example-project",
		Principal:  "app@example-project.iam.gserviceaccount.com",
		Credential: "projects/example-project/serviceAccounts/app@example-project.iam.gserviceaccount.com/keys/0123456789abcdef",
		SourceIP:   "203.0.113.10", UserAgent: "google-cloud-sdk gcloud/500.0.0",
		Service:  "secretmanager.googleapis.com",
		Action:   "google.cloud.secretmanager.v1.SecretManagerService.AccessSecretVersion",
		Resource: "projects/1/secrets/db/versions/1", EventID: "i-1",
	}
	if got != want {
		t.Errorf("cloud = %+v\nwant    %+v", got, want)
	}
	if out, _ := json.Marshal(ev); strings.Contains(string(out), "DO-NOT-COPY") {
		t.Error("the request body reached the event")
	}
}

func TestDecodeVariants(t *testing.T) {
	replace := func(old, new string) string {
		if !strings.Contains(secretAccess, old) {
			t.Fatalf("fixture does not contain %q", old)
		}
		return strings.Replace(secretAccess, old, new, 1)
	}
	for name, tc := range map[string]struct {
		line  string
		check func(c *event.Cloud) bool
	}{
		"denied":          {replace(`"status":{}`, `"status":{"code":7,"message":"denied"}`), func(c *event.Cloud) bool { return c.ErrorCode == "PERMISSION_DENIED" }},
		"unknown code":    {replace(`"status":{}`, `"status":{"code":99}`), func(c *event.Cloud) bool { return c.ErrorCode == "CODE_99" }},
		"private caller":  {replace(`"callerIp":"203.0.113.10"`, `"callerIp":"private"`), func(c *event.Cloud) bool { return c.ByService && c.SourceIP == "" }},
		"odd caller":      {replace(`"callerIp":"203.0.113.10"`, `"callerIp":"gce-internal-ip"`), func(c *event.Cloud) bool { return !c.ByService && c.SourceIP == "" }},
		"write":           {replace(`DATA_READ`, `ADMIN_WRITE`), func(c *event.Cloud) bool { return c.ReadOnly != nil && !*c.ReadOnly }},
		"unknown access":  {replace(`,"permissionType":"DATA_READ"`, ``), func(c *event.Cloud) bool { return c.ReadOnly == nil }},
		"federated":       {replace(`"principalEmail":"app@example-project.iam.gserviceaccount.com"`, `"principalSubject":"principal://iam.googleapis.com/x"`), func(c *event.Cloud) bool { return c.Principal == "principal://iam.googleapis.com/x" }},
		"organisation":    {strings.Replace(replace(`"project_id":"example-project",`, ``), `projects/example-project/logs`, `organizations/123/logs`, 1), func(c *event.Cloud) bool { return c.Account == "organizations/123" }},
		"first operation": {replace(`"severity"`, `"operation":{"id":"o","first":true},"severity"`), func(c *event.Cloud) bool { return c.Action != "" }},
	} {
		t.Run(name, func(t *testing.T) {
			evs := decode(t, tc.line)
			if len(evs) != 1 || !tc.check(evs[0].Cloud) {
				t.Errorf("unexpected result: %+v", evs)
			}
		})
	}
}

func TestDecodeSkips(t *testing.T) {
	for name, line := range map[string]string{
		"system event":      strings.Replace(secretAccess, "%2Fdata_access", "%2Fsystem_event", 1),
		"end of operation":  strings.Replace(secretAccess, `"severity"`, `"operation":{"id":"o","last":true},"severity"`, 1),
		"application log":   `{"logName":"projects/p/logs/app","timestamp":"2026-12-23T10:00:05Z","textPayload":"hello"}`,
		"other protobuffer": `{"logName":"projects/p/logs/app","protoPayload":{"@type":"type.googleapis.com/google.appengine.logging.v1.RequestLog"}}`,
	} {
		if evs := decode(t, line); len(evs) != 0 {
			t.Errorf("%s: got %d events, want none", name, len(evs))
		}
	}
}

var malformed = []string{
	``, `{`, `null`, `[]`, `7`, `{}`, `{"protoPayload":"x"}`,
	`{"protoPayload":{"@type":"type.googleapis.com/google.cloud.audit.AuditLog"}}`,
	`{"protoPayload":{"@type":"type.googleapis.com/google.cloud.audit.AuditLog","methodName":"x"}}`,
	`{"timestamp":"now","protoPayload":{"@type":"type.googleapis.com/google.cloud.audit.AuditLog","methodName":"x"}}`,
	`{"timestamp":"2026-12-23T10:00:05Z","protoPayload":{"@type":"type.googleapis.com/google.cloud.audit.AuditLog","methodName":"x","status":{"code":"x"}}}`,
	`{"protoPayload":` + strings.Repeat(`{"a":`, 20000) + `1` + strings.Repeat(`}`, 20000) + `}`,
}

func TestDecodeMalformed(t *testing.T) {
	for i, line := range malformed {
		if evs, err := New().Decode([]byte(line)); err == nil || len(evs) != 0 {
			t.Errorf("case %d: got %d events, err %v; want an error", i, len(evs), err)
		}
	}
}

func FuzzDecode(f *testing.F) {
	f.Add([]byte(secretAccess))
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
	})
}
