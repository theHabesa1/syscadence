// Package cloudtrail decodes AWS CloudTrail records.
//
// Three shapes are accepted, one JSON value per line: a bare record, an
// EventBridge envelope with the record in "detail", and a CloudTrail log file
// object with a "Records" array. ReadFile streams log files whose single line is
// too long for source.Read.
//
// Field meanings follow the CloudTrail record reference:
// https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html
//
// Request parameters can hold sensitive values. The decoder copies at most one
// resource identifier out of them, chosen by an allow list, and drops the rest.
package cloudtrail

import (
	"bytes"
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
const Sensor = "cloudtrail"

const (
	// CloudTrail truncates its own string fields at 1 KB. The limits here keep
	// memory bounded when a record did not come from CloudTrail.
	maxField    = 1024
	maxResource = 512
)

// New returns a decoder for CloudTrail JSON lines.
func New() source.Decoder { return decoder{} }

type decoder struct{}

// Flush implements source.Decoder. The decoder holds nothing back.
func (decoder) Flush() []event.Event { return nil }

// envelope recognises the three shapes. Only the keys that tell them apart are
// decoded here.
type envelope struct {
	Records    json.RawMessage `json:"Records"`
	Detail     json.RawMessage `json:"detail"`
	DetailType string          `json:"detail-type"`
}

// Decode implements source.Decoder.
//
// In a file object, a bad record is skipped when others are good, because
// source.Read drops all events of a line that returns an error. The line fails
// only when no record in it could be decoded.
func (decoder) Decode(line []byte) ([]event.Event, error) {
	var env envelope
	if err := json.Unmarshal(line, &env); err != nil {
		return nil, fmt.Errorf("cloudtrail: %w", err)
	}
	switch {
	case present(env.Records):
		return decodeRecords(env.Records)
	case env.DetailType != "":
		if !strings.HasSuffix(env.DetailType, "via CloudTrail") {
			return nil, nil // another EventBridge event on the same bus
		}
		if !present(env.Detail) {
			return nil, errors.New("cloudtrail: envelope has no detail")
		}
		return single(decodeRecord(env.Detail))
	default:
		return single(decodeRecord(line))
	}
}

func present(raw json.RawMessage) bool {
	return len(raw) > 0 && !bytes.Equal(raw, []byte("null"))
}

func single(ev *event.Event, err error) ([]event.Event, error) {
	if err != nil || ev == nil {
		return nil, err
	}
	return []event.Event{*ev}, nil
}

func decodeRecords(raw json.RawMessage) ([]event.Event, error) {
	var records []json.RawMessage
	if err := json.Unmarshal(raw, &records); err != nil {
		return nil, fmt.Errorf("cloudtrail: Records: %w", err)
	}
	var (
		events []event.Event
		first  error
		good   int
	)
	for i, r := range records {
		ev, err := decodeRecord(r)
		if err != nil {
			if first == nil {
				first = fmt.Errorf("record %d: %w", i, err)
			}
			continue
		}
		good++
		if ev != nil {
			events = append(events, *ev)
		}
	}
	if good == 0 && first != nil {
		return nil, first
	}
	return events, nil
}

type record struct {
	EventTime          string          `json:"eventTime"`
	EventSource        string          `json:"eventSource"`
	EventName          string          `json:"eventName"`
	EventType          string          `json:"eventType"`
	AWSRegion          string          `json:"awsRegion"`
	SourceIPAddress    string          `json:"sourceIPAddress"`
	UserAgent          string          `json:"userAgent"`
	ErrorCode          string          `json:"errorCode"`
	ReadOnly           *looseBool      `json:"readOnly"`
	EventID            string          `json:"eventID"`
	SharedEventID      string          `json:"sharedEventID"`
	RecipientAccountID string          `json:"recipientAccountId"`
	UserIdentity       identity        `json:"userIdentity"`
	RequestParameters  json.RawMessage `json:"requestParameters"`
	Resources          []struct {
		ARN string `json:"ARN"`
	} `json:"resources"`
}

type identity struct {
	Type           string `json:"type"`
	PrincipalID    string `json:"principalId"`
	ARN            string `json:"arn"`
	AccountID      string `json:"accountId"`
	AccessKeyID    string `json:"accessKeyId"`
	CredentialID   string `json:"credentialId"` // set for bearer tokens only
	UserName       string `json:"userName"`
	InvokedBy      string `json:"invokedBy"`
	SessionContext struct {
		SessionIssuer struct {
			ARN string `json:"arn"`
		} `json:"sessionIssuer"`
	} `json:"sessionContext"`
	OnBehalfOf struct {
		UserID string `json:"userId"`
	} `json:"onBehalfOf"`
}

// looseBool accepts true and "true": CloudTrail writes readOnly as a boolean
// but other flags of the same record as strings.
type looseBool bool

func (b *looseBool) UnmarshalJSON(data []byte) error {
	switch string(bytes.ToLower(bytes.Trim(data, `"`))) {
	case "true":
		*b = true
	case "false":
		*b = false
	default:
		return errors.New("not a boolean")
	}
	return nil
}

// callTypes are the event types that describe something a caller did.
// AwsServiceEvent (written by AWS itself, for example the completion record of
// a Bedrock stream) and CloudTrail Insights would count activity twice.
var callTypes = map[string]bool{
	"":                 true, // records older than eventVersion 1.02
	"AwsApiCall":       true,
	"AwsConsoleAction": true,
	"AwsConsoleSignIn": true,
	"AwsVpceEvents":    true,
}

// decodeRecord returns nil without an error for records of no interest.
func decodeRecord(raw []byte) (*event.Event, error) {
	var r record
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, fmt.Errorf("cloudtrail: %w", err)
	}
	if !callTypes[r.EventType] {
		return nil, nil
	}
	if r.EventName == "" || r.EventSource == "" {
		return nil, errors.New("cloudtrail: not a CloudTrail record: eventName or eventSource is missing")
	}
	at, err := time.Parse(time.RFC3339, r.EventTime)
	if err != nil {
		// The parse error would repeat the input, so it is not wrapped.
		return nil, errors.New("cloudtrail: eventTime is missing or not RFC 3339")
	}
	c := &event.Cloud{
		Provider:   "aws",
		Account:    clip(first(r.UserIdentity.AccountID, r.RecipientAccountID), maxField),
		Region:     clip(r.AWSRegion, maxField),
		Principal:  clip(r.UserIdentity.principal(), maxField),
		Credential: clip(first(r.UserIdentity.AccessKeyID, r.UserIdentity.CredentialID), maxField),
		SourceIP:   clip(r.SourceIPAddress, maxField),
		UserAgent:  clip(r.UserAgent, maxField),
		Service:    clip(strings.ToLower(r.EventSource), maxField),
		Action:     clip(r.EventName, maxField),
		ErrorCode:  clip(r.ErrorCode, maxField),
		Resource:   clip(r.resource(), maxResource),
		// In an organisation trail one call can be delivered to two accounts.
		// Both copies share sharedEventID and differ in eventID.
		EventID:   clip(first(r.SharedEventID, r.EventID), maxField),
		ByService: r.UserIdentity.InvokedBy != "" || awsAddress(r.SourceIPAddress),
	}
	if r.ReadOnly != nil {
		c.ReadOnly = event.Ptr(bool(*r.ReadOnly))
	}
	return &event.Event{Time: at.UTC(), Kind: event.KindCloudAPI, Sensor: Sensor, Cloud: c}, nil
}

// principal picks the most specific name for the caller. Which fields exist
// depends on the identity type.
func (u identity) principal() string {
	return first(u.ARN, u.SessionContext.SessionIssuer.ARN, u.OnBehalfOf.UserID, u.PrincipalID, u.UserName, u.AccountID)
}

// awsAddress reports whether the source address says that AWS made the call.
// CloudTrail writes a service's DNS name or "AWS Internal" there. The value
// comes from AWS and not from the caller. The user agent has similar values,
// but the caller chooses it, so it must never exclude an event.
func awsAddress(s string) bool {
	if s == "" {
		return false
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return false
	}
	return strings.HasPrefix(s, "AWS Internal") || strings.HasSuffix(s, ".amazonaws.com")
}

// resourceParam names the one request parameter that identifies the target of
// an action. No other parameter is read. A parameter that a service does not
// log leaves Resource empty.
var resourceParam = map[string]string{
	"AssumeRole":                          "roleArn",
	"GetSecretValue":                      "secretId",
	"DescribeSecret":                      "secretId",
	"GetParameter":                        "name",
	"GetParameterHistory":                 "name",
	"GetParametersByPath":                 "path",
	"CreateAccessKey":                     "userName",
	"CreateLoginProfile":                  "userName",
	"UpdateLoginProfile":                  "userName",
	"CreateServiceSpecificCredential":     "userName",
	"CreateUser":                          "userName",
	"AttachUserPolicy":                    "policyArn",
	"AttachRolePolicy":                    "policyArn",
	"AttachGroupPolicy":                   "policyArn",
	"UpdateAssumeRolePolicy":              "roleName",
	"StopLogging":                         "name",
	"DeleteTrail":                         "name",
	"UpdateTrail":                         "name",
	"PutEventSelectors":                   "trailName",
	"DeleteDetector":                      "detectorId",
	"UpdateDetector":                      "detectorId",
	"InvokeModel":                         "modelId",
	"InvokeModelWithResponseStream":       "modelId",
	"InvokeModelWithBidirectionalStream":  "modelId",
	"Converse":                            "modelId",
	"ConverseStream":                      "modelId",
	"GetFoundationModelAvailability":      "modelId",
	"GetFunction20150331v2":               "functionName",
	"UpdateFunctionConfiguration20150331": "functionName",
}

func (r record) resource() string {
	for _, res := range r.Resources {
		if res.ARN != "" {
			return res.ARN
		}
	}
	key, ok := resourceParam[r.EventName]
	if !ok || !present(r.RequestParameters) {
		return ""
	}
	var params map[string]json.RawMessage
	if json.Unmarshal(r.RequestParameters, &params) != nil {
		return "" // some services log an array or a string here
	}
	var value string
	if json.Unmarshal(params[key], &value) != nil {
		return ""
	}
	return value
}

func first(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

// clip shortens s to at most n bytes without cutting a character in half. The
// copy lets the rest of a large input line be freed.
func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.Clone(strings.ToValidUTF8(s[:n], ""))
}
