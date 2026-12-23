package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/theHabesa1/syscadence/internal/verdict"
)

// Receivers of verdicts.
const (
	toSecurityHub = "securityhub"
	toSNS         = "sns"
)

type deliverer struct {
	client      *awsClient
	account     string // of this function; Security Hub accepts no other
	partition   string
	topic       string
	securityHub bool
	notifyFrom  verdict.Severity // least severity that goes to SNS
}

// receivers decides where a verdict goes.
func (d *deliverer) receivers(v verdict.Verdict) []string {
	var to []string
	if d.securityHub {
		to = append(to, toSecurityHub)
	}
	if d.topic != "" && v.Severity.Rank() >= d.notifyFrom.Rank() {
		to = append(to, toSNS)
	}
	return to
}

func (d *deliverer) send(ctx context.Context, to string, v verdict.Verdict) error {
	switch to {
	case toSecurityHub:
		return d.importFinding(ctx, v)
	case toSNS:
		return d.publish(ctx, v)
	}
	return fmt.Errorf("unknown receiver %q", to)
}

// publish sends the verdict as JSON, so that a subscriber can forward it.
func (d *deliverer) publish(ctx context.Context, v verdict.Verdict) error {
	message, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	form := url.Values{
		"Action": {"Publish"}, "Version": {"2010-03-31"}, "TopicArn": {d.topic},
		"Subject": {subject(v)}, "Message": {string(message)},
	}
	_, err = d.client.do(ctx, request{
		service: "sns", path: "/", contentType: "application/x-www-form-urlencoded; charset=utf-8", body: []byte(form.Encode()),
	})
	return err
}

// subject fits the rules of SNS: under 100 characters and no control characters.
func subject(v verdict.Verdict) string {
	s := strings.Map(func(r rune) rune {
		if r < 0x20 || r > 0x7e {
			return -1
		}
		return r
	}, strings.ToUpper(string(v.Severity))+": "+v.Title)
	return s[:min(len(s), 99)]
}

// importFinding sends the verdict to Security Hub. A later revision has the same
// Id and a later UpdatedAt, so it updates the finding.
func (d *deliverer) importFinding(ctx context.Context, v verdict.Verdict) error {
	body, err := json.Marshal(map[string]any{"Findings": []any{d.finding(v)}})
	if err != nil {
		return err
	}
	data, err := d.client.do(ctx, request{
		service: "securityhub", path: "/findings/import", contentType: "application/json", body: body,
	})
	if err != nil {
		return err
	}
	var out struct {
		FailedCount    int `json:"FailedCount"`
		FailedFindings []struct {
			ErrorCode string `json:"ErrorCode"`
		} `json:"FailedFindings"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return fmt.Errorf("securityhub: unexpected answer: %w", err)
	}
	if out.FailedCount > 0 {
		code := "unknown reason"
		if len(out.FailedFindings) > 0 {
			code = out.FailedFindings[0].ErrorCode
		}
		return &apiError{service: "securityhub", status: 200, code: code}
	}
	return nil
}

// findingTypes maps signals to the finding types taxonomy of ASFF.
var findingTypes = []struct{ signal, name string }{
	{"cloud.permission_probe", "TTPs/Discovery"},
	{"cloud.service_breadth", "TTPs/Discovery"},
	{"cloud.secret_reads", "TTPs/Credential Access"},
	{"cloud.persistence", "TTPs/Persistence"},
	{"cloud.defense_evasion", "TTPs/Defense Evasion"},
	{"cloud.model_abuse", "Effects/Resource Consumption"},
}

// finding converts a verdict to the AWS Security Finding Format. Required fields:
// https://docs.aws.amazon.com/securityhub/latest/userguide/asff-required-attributes.html
func (d *deliverer) finding(v verdict.Verdict) map[string]any {
	types := []string{"Unusual Behaviors/User"}
	seen := map[string]bool{}
	fields := map[string]string{
		"syscadence/class": string(v.Class), "syscadence/sessionId": v.SessionID,
		"syscadence/revision":   strconv.Itoa(v.Revision),
		"syscadence/agentScore": strconv.Itoa(v.AgentScore), "syscadence/offensiveScore": strconv.Itoa(v.OffensiveScore),
		"syscadence/calls":    strconv.Itoa(v.Metrics.Commands),
		"syscadence/actions":  strconv.Itoa(v.Metrics.CloudActions),
		"syscadence/services": strconv.Itoa(v.Metrics.CloudServices),
		"syscadence/denied":   strconv.Itoa(v.Metrics.CloudDenied),
		"syscadence/attack":   strings.Join(v.Attack, " "),
	}
	for _, s := range v.Signals {
		// ProductFields takes 50 entries; there are twelve signals.
		fields["signal/"+s.ID] = limit(strings.TrimSpace(s.Summary+" "+strings.Join(s.Evidence, "; ")), 2000)
		for _, t := range findingTypes {
			if t.signal == s.ID && !seen[t.name] {
				seen[t.name] = true
				types = append(types, t.name)
			}
		}
	}
	resource := map[string]any{"Type": "Other", "Id": "unknown", "Partition": d.partition, "Region": d.client.region}
	if c := v.Cloud; c != nil {
		for name, value := range map[string]string{
			"syscadence/principal": c.Principal, "syscadence/sourceIp": c.SourceIP,
			"syscadence/userAgent": c.UserAgent, "syscadence/callerAccount": c.Account,
		} {
			if value != "" {
				fields[name] = limit(value, 2000)
			}
		}
		if c.Principal != "" {
			resource["Id"] = limit(c.Principal, 512)
		}
		if strings.HasPrefix(c.Credential, "AKIA") || strings.HasPrefix(c.Credential, "ASIA") {
			resource["Type"] = "AwsIamAccessKey"
			resource["Id"] = "AWS::IAM::AccessKey:" + c.Credential
			resource["Details"] = map[string]any{"AwsIamAccessKey": map[string]any{
				"PrincipalName": limit(c.Principal[strings.LastIndexByte(c.Principal, '/')+1:], 256),
			}}
		}
	}
	for k, s := range fields {
		if s == "" {
			delete(fields, k)
		}
	}
	return map[string]any{
		"SchemaVersion": "2018-10-08",
		"Id":            "syscadence/" + d.client.region + "/" + d.account + "/" + v.ID,
		"ProductArn":    "arn:" + d.partition + ":securityhub:" + d.client.region + ":" + d.account + ":product/" + d.account + "/default",
		"GeneratorId":   "syscadence-cloud-session",
		"AwsAccountId":  d.account,
		// The first sighting stays the same over all revisions.
		"CreatedAt": stamp(v.FirstSeen), "UpdatedAt": stamp(v.EmittedAt),
		"FirstObservedAt": stamp(v.FirstSeen), "LastObservedAt": stamp(v.LastSeen),
		"Title": limit(v.Title, 256), "Description": limit(v.Summary, 1024),
		"FindingProviderFields": map[string]any{
			"Severity": map[string]string{"Label": strings.ToUpper(string(v.Severity)), "Original": strconv.Itoa(v.Score)},
			"Types":    types,
		},
		"ProductFields": fields,
		"Resources":     []any{resource},
	}
}

// limit shortens s to n bytes at a character boundary.
func limit(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "")
}
