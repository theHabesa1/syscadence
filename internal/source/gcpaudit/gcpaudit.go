// Package gcpaudit decodes Google Cloud audit logs: Cloud Logging LogEntry
// objects, one per line, whose protoPayload is an AuditLog.
//
// Field meanings follow
// https://docs.cloud.google.com/logging/docs/reference/audit/auditlog/rest/Shared.Types/AuditLog
// and https://docs.cloud.google.com/logging/docs/reference/v2/rest/v2/LogEntry.
//
// The request, response and metadata objects are never read.
package gcpaudit

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/theHabesa1/syscadence/internal/event"
	"github.com/theHabesa1/syscadence/internal/source"
)

// Sensor is the value of event.Event.Sensor for decoded records.
const Sensor = "gcpaudit"

const (
	auditType   = "type.googleapis.com/google.cloud.audit.AuditLog"
	keyPrefix   = "//iam.googleapis.com/"
	maxField    = 1024
	maxResource = 512
)

// New returns a decoder for Cloud Logging JSON lines.
func New() source.Decoder { return decoder{} }

type decoder struct{}

// Flush implements source.Decoder. The decoder holds nothing back.
func (decoder) Flush() []event.Event { return nil }

type logEntry struct {
	LogName          string `json:"logName"`
	Timestamp        string `json:"timestamp"`
	ReceiveTimestamp string `json:"receiveTimestamp"`
	InsertID         string `json:"insertId"`
	Resource         struct {
		// Labels are strings in the API. RawMessage keeps an odd value in a
		// label we do not use from failing the whole record.
		Labels map[string]json.RawMessage `json:"labels"`
	} `json:"resource"`
	Operation *struct {
		First bool `json:"first"`
		Last  bool `json:"last"`
	} `json:"operation"`
	ProtoPayload *auditLog `json:"protoPayload"`
}

type auditLog struct {
	Type         string `json:"@type"`
	ServiceName  string `json:"serviceName"`
	MethodName   string `json:"methodName"`
	ResourceName string `json:"resourceName"`
	Status       struct {
		Code int `json:"code"`
	} `json:"status"`
	AuthenticationInfo struct {
		PrincipalEmail        string `json:"principalEmail"`
		PrincipalSubject      string `json:"principalSubject"`
		ServiceAccountKeyName string `json:"serviceAccountKeyName"`
	} `json:"authenticationInfo"`
	AuthorizationInfo []struct {
		PermissionType string `json:"permissionType"`
	} `json:"authorizationInfo"`
	RequestMetadata struct {
		CallerIP                string `json:"callerIp"`
		CallerSuppliedUserAgent string `json:"callerSuppliedUserAgent"`
	} `json:"requestMetadata"`
}

// Decode implements source.Decoder.
func (decoder) Decode(line []byte) ([]event.Event, error) {
	var e logEntry
	if err := json.Unmarshal(line, &e); err != nil {
		return nil, fmt.Errorf("gcpaudit: %w", err)
	}
	p := e.ProtoPayload
	if p == nil || p.Type != auditType {
		if e.LogName == "" {
			return nil, errors.New("gcpaudit: not a Cloud Logging entry: logName is missing")
		}
		return nil, nil // an ordinary application log
	}
	if e.byGoogle() || e.repeats() {
		return nil, nil
	}
	if p.MethodName == "" {
		return nil, errors.New("gcpaudit: methodName is missing")
	}
	at, err := e.time()
	if err != nil {
		return nil, err
	}
	c := &event.Cloud{
		Provider:   "gcp",
		Account:    clip(e.project(), maxField),
		Principal:  clip(first(p.AuthenticationInfo.PrincipalEmail, p.AuthenticationInfo.PrincipalSubject), maxField),
		Credential: clip(strings.TrimPrefix(p.AuthenticationInfo.ServiceAccountKeyName, keyPrefix), maxField),
		UserAgent:  clip(p.RequestMetadata.CallerSuppliedUserAgent, maxField),
		Service:    clip(strings.ToLower(p.ServiceName), maxField),
		Action:     clip(p.MethodName, maxField),
		ErrorCode:  codeName(p.Status.Code),
		ReadOnly:   e.readOnly(),
		Resource:   clip(p.ResourceName, maxResource),
		EventID:    clip(e.InsertID, maxField),
		// Google writes "private" for calls between its own services.
		ByService: p.RequestMetadata.CallerIP == "private",
	}
	// callerIp also holds words such as "private" or a redaction marker. Only a
	// real address goes into SourceIP: unknown is not a value.
	if ip, err := netip.ParseAddr(p.RequestMetadata.CallerIP); err == nil {
		c.SourceIP = ip.String()
	}
	return []event.Event{{Time: at.UTC(), Kind: event.KindCloudAPI, Sensor: Sensor, Cloud: c}}, nil
}

// byGoogle reports System Event logs. Google's own systems write them, not a
// caller.
func (e *logEntry) byGoogle() bool { return strings.HasSuffix(e.LogName, "%2Fsystem_event") }

// repeats reports the closing entry of a long-running operation. The first
// entry already counted the call.
func (e *logEntry) repeats() bool {
	return e.Operation != nil && e.Operation.Last && !e.Operation.First
}

func (e *logEntry) time() (time.Time, error) {
	for _, s := range []string{e.Timestamp, e.ReceiveTimestamp} {
		if at, err := time.Parse(time.RFC3339, s); err == nil {
			return at, nil
		}
	}
	return time.Time{}, errors.New("gcpaudit: timestamp is missing or not RFC 3339")
}

// project returns the project the call was logged in, or the folder or
// organisation ("organizations/123") when there is no project.
func (e *logEntry) project() string {
	var id string
	if json.Unmarshal(e.Resource.Labels["project_id"], &id) == nil && id != "" {
		return id
	}
	parent, _, ok := strings.Cut(e.LogName, "/logs/")
	if !ok {
		return ""
	}
	return strings.TrimPrefix(parent, "projects/")
}

// readOnly derives the access type from the permissions that were checked. Admin
// Activity logs hold changes only, so the log name decides when no permission
// type was logged.
func (e *logEntry) readOnly() *bool {
	read := false
	for _, a := range e.ProtoPayload.AuthorizationInfo {
		switch a.PermissionType {
		case "ADMIN_WRITE", "DATA_WRITE":
			return event.Ptr(false)
		case "ADMIN_READ", "DATA_READ":
			read = true
		}
	}
	if read {
		return event.Ptr(true)
	}
	if strings.HasSuffix(e.LogName, "%2Factivity") {
		return event.Ptr(false)
	}
	return nil
}

// codes are the names of google.rpc.Code, indexed by value.
var codes = [...]string{
	"", "CANCELLED", "UNKNOWN", "INVALID_ARGUMENT", "DEADLINE_EXCEEDED",
	"NOT_FOUND", "ALREADY_EXISTS", "PERMISSION_DENIED", "RESOURCE_EXHAUSTED",
	"FAILED_PRECONDITION", "ABORTED", "OUT_OF_RANGE", "UNIMPLEMENTED",
	"INTERNAL", "UNAVAILABLE", "DATA_LOSS", "UNAUTHENTICATED",
}

func codeName(code int) string {
	if code < 0 || code >= len(codes) {
		return fmt.Sprintf("CODE_%d", code)
	}
	return codes[code]
}

func first(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

// clip shortens s to at most n bytes without cutting a character in half.
func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.Clone(strings.ToValidUTF8(s[:n], ""))
}
