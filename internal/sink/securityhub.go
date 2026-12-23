package sink

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/theHabesa1/syscadence/internal/redact"
	"github.com/theHabesa1/syscadence/internal/verdict"
)

// Limits of BatchImportFindings: 100 findings per request and 240 KB per
// finding (https://docs.aws.amazon.com/securityhub/1.0/APIReference/API_BatchImportFindings.html).
// The fields below are shortened far more than that. The size of a request is
// not documented, so the third number is only a precaution.
const (
	hubItems   = 100
	hubBody    = 5_000_000
	hubVerdict = 60_000
)

type securityHubSink struct {
	name    string
	client  *client
	url     *url.URL
	account string
	region  string
	keys    *cache[awsKeys]
}

func newSecurityHub(name string, c *client, api *url.URL, account, region string, keys *cache[awsKeys]) *securityHubSink {
	return &securityHubSink{name: name, client: c, url: api.JoinPath("findings/import"), account: account, region: region, keys: keys}
}

// awsPartition returns the partition and the DNS suffix of a region.
func awsPartition(region string) (partition, suffix string) {
	switch {
	case strings.HasPrefix(region, "cn-"):
		return "aws-cn", "amazonaws.com.cn"
	case strings.HasPrefix(region, "us-gov-"):
		return "aws-us-gov", "amazonaws.com"
	}
	return "aws", "amazonaws.com"
}

func (s *securityHubSink) Name() string { return s.name }

func (s *securityHubSink) Send(ctx context.Context, batch []verdict.Verdict) error {
	latest, positions := latestRevisions(batch)
	env := envelope{open: `{"Findings":[`, close: "]}", maxItems: hubItems, maxBytes: hubBody}
	ids := make([]string, len(latest))
	chunks, failed := env.split(len(latest), func(i int) ([]byte, error) {
		v, _, err := fit(latest[i], hubVerdict)
		if err != nil {
			return nil, err
		}
		finding := ASFF(v, s.account, s.region)
		ids[i], _ = finding["Id"].(string)
		data, err := marshal(finding)
		if err != nil {
			return nil, unencodable(err)
		}
		return data, nil
	})
	err := sendChunks(ctx, len(latest), chunks, failed, func(ctx context.Context, c *chunk) error {
		return s.post(ctx, c, ids)
	})
	pe, ok := err.(*PartialError)
	if !ok {
		return err
	}
	for i := range pe.Items {
		pe.Items[i].Index = positions[pe.Items[i].Index]
	}
	pe.Total = len(batch)
	return pe
}

// latestRevisions keeps the newest revision of each verdict. A finding is
// updated in place, so older revisions in the same request would be lost
// anyway, and two findings with one Id make the answer ambiguous.
func latestRevisions(batch []verdict.Verdict) (latest []verdict.Verdict, positions []int) {
	best := make(map[string]int, len(batch))
	for i, v := range batch {
		if j, ok := best[v.ID]; !ok || v.Revision >= batch[j].Revision {
			best[v.ID] = i
		}
	}
	for i, v := range batch {
		if best[v.ID] == i {
			latest, positions = append(latest, v), append(positions, i)
		}
	}
	return latest, positions
}

func (s *securityHubSink) post(ctx context.Context, c *chunk, ids []string) error {
	body := c.body()
	res, err := s.client.do(ctx, call{
		service: s.name, detail: awsDetail, judge: judgeAWS, renew: s.keys.drop,
		build: func(ctx context.Context) (*http.Request, error) {
			req, err := request(ctx, http.MethodPost, s.url, "application/json", body)
			if err != nil {
				return nil, err
			}
			keys, err := s.keys.get(ctx)
			if err != nil {
				return nil, err
			}
			signV4(req, body, keys, s.region, "securityhub", s.client.now())
			return req, nil
		},
	})
	if err != nil {
		return err
	}
	return s.failures(c, ids, res.body)
}

// failures reads the findings that a successful call did not import.
func (s *securityHubSink) failures(c *chunk, ids []string, body []byte) error {
	var a struct {
		FailedCount    int
		FailedFindings []struct{ Id, ErrorCode, ErrorMessage string }
	}
	if err := json.Unmarshal(body, &a); err != nil {
		return fmt.Errorf("%s: the answer to the import cannot be read", s.name)
	}
	position := make(map[string]int, len(c.index))
	for i, n := range c.index {
		position[ids[n]] = i
	}
	var items []ItemError
	for _, f := range a.FailedFindings {
		i, ok := position[f.Id]
		if !ok {
			continue
		}
		delete(position, f.Id)
		kind := errItem
		if strings.Contains(strings.ToLower(f.ErrorCode), "invalid") {
			kind = ErrRejected
		}
		items = append(items, ItemError{i, fmt.Errorf("%s: %w: %s %s", s.name, kind, safeName(f.ErrorCode), redact.Evidence(f.ErrorMessage, 200))})
	}
	if len(items) == 0 && a.FailedCount > 0 {
		// Never report success for findings that AWS says it did not take.
		return fmt.Errorf("%s: %d findings were not imported and the answer does not say which", s.name, a.FailedCount)
	}
	return partial(len(c.index), items)
}

type awsError struct {
	Type    string `json:"__type"`
	Code    string `json:"Code"`
	Message string `json:"Message"`
}

func awsErrorCode(header http.Header, body []byte) string {
	code := header.Get("X-Amzn-Errortype")
	if code == "" {
		var e awsError
		if json.Unmarshal(body, &e) == nil {
			code = e.Code
			if code == "" {
				code = e.Type
			}
		}
	}
	code, _, _ = strings.Cut(code, ":")
	if i := strings.LastIndexByte(code, '#'); i >= 0 {
		code = code[i+1:]
	}
	return safeName(code)
}

// judgeAWS separates the meanings of 400. Only a complaint about the findings
// themselves is a rejection. Throttling, an expired session or a wrong clock
// can use the same status, and a verdict must not be thrown away for those.
func judgeAWS(se *StatusError, header http.Header, body []byte) error {
	if se.Code != http.StatusBadRequest {
		return nil
	}
	code := awsErrorCode(header, body)
	switch {
	case strings.Contains(code, "Throttl") || code == "RequestLimitExceeded" || code == "LimitExceededException":
		se.transient = true
	case strings.HasPrefix(code, "InvalidInput") || strings.HasPrefix(code, "Validation") || strings.HasPrefix(code, "Serialization"):
	default:
		se.config = true
	}
	return nil
}

func awsDetail(body []byte) string {
	var e awsError
	if json.Unmarshal(body, &e) != nil || e.Message == "" {
		return excerpt(body)
	}
	return excerpt([]byte(awsErrorCode(http.Header{}, body) + " " + e.Message))
}

const asffTime = "2006-01-02T15:04:05.000Z"

var (
	instanceRE  = regexp.MustCompile(`^i-[0-9a-f]{8,17}$`)
	accessKeyRE = regexp.MustCompile(`^(AKIA|ASIA)[A-Z0-9]{12,124}$`)
)

// ASFF converts a verdict into a finding in the AWS Security Finding Format.
// The Id does not contain the revision: a new revision updates the finding.
// https://docs.aws.amazon.com/securityhub/1.0/APIReference/API_AwsSecurityFinding.html
func ASFF(v verdict.Verdict, account, region string) map[string]any {
	partition, _ := awsPartition(region)
	updated := emitted(v)
	created := updated
	if !v.FirstSeen.IsZero() {
		created = v.FirstSeen.UTC()
	}
	finding := map[string]any{
		"SchemaVersion": "2018-10-08",
		"Id":            clip("syscadence/"+account+"/"+region+"/"+v.ID, 512),
		"ProductArn":    fmt.Sprintf("arn:%s:securityhub:%s:%s:product/%s/default", partition, region, account, account),
		"GeneratorId":   "syscadence/" + clip(string(v.Class), 100),
		"AwsAccountId":  account,
		"CreatedAt":     created.Format(asffTime),
		"UpdatedAt":     updated.Format(asffTime),
		"Title":         clip(said(v.Title, "Syscadence verdict"), 256),
		"Description":   clip(said(v.Summary, said(v.Title, "Syscadence verdict")), 1024),
		// Severity and Types belong here and not at the top level, which is
		// reserved for the customer's own changes.
		"FindingProviderFields": map[string]any{
			"Severity": map[string]any{"Label": asffSeverity(v.Severity), "Original": strconv.Itoa(v.Score)},
			"Types":    asffTypes(v),
		},
		"ProductFields": asffProductFields(v),
		"Resources":     asffResources(v, partition, account, region),
	}
	if !v.FirstSeen.IsZero() {
		finding["FirstObservedAt"] = v.FirstSeen.UTC().Format(asffTime)
	}
	if !v.LastSeen.IsZero() {
		finding["LastObservedAt"] = v.LastSeen.UTC().Format(asffTime)
	}
	if p := asffProcess(v); len(p) > 0 {
		finding["Process"] = p
	}
	return finding
}

// said returns s, or other when s is blank. ASFF refuses blank strings.
func said(s, other string) string {
	if strings.TrimSpace(s) == "" {
		return other
	}
	return s
}

func asffSeverity(s verdict.Severity) string {
	if s.Rank() == 0 {
		return "INFORMATIONAL"
	}
	return strings.ToUpper(string(s))
}

func asffTypes(v verdict.Verdict) []string {
	unusual, tactic := "Unusual Behaviors/Process", "TTPs/Execution"
	if v.Cloud != nil {
		unusual, tactic = "Unusual Behaviors/User", "TTPs/Discovery"
	}
	if v.Class == verdict.AgentActive {
		return []string{unusual}
	}
	return []string{tactic, unusual}
}

func asffProductFields(v verdict.Verdict) map[string]string {
	out := map[string]string{}
	add := func(key, value string) {
		if strings.TrimSpace(value) != "" {
			out["syscadence/"+key] = clip(value, 2048)
		}
	}
	add("schema", v.Schema)
	add("verdict_id", v.ID)
	add("revision", strconv.Itoa(v.Revision))
	add("session_id", v.SessionID)
	add("class", string(v.Class))
	add("score", strconv.Itoa(v.Score))
	add("agent_score", strconv.Itoa(v.AgentScore))
	add("offensive_score", strconv.Itoa(v.OffensiveScore))
	add("host_role", v.HostRole)
	add("sensor_version", v.Version)
	add("signals", strings.Join(v.SignalIDs(), ","))
	add("attack", strings.Join(v.Attack, ","))
	if v.Root != nil {
		add("root_command_line", v.Root.CommandLine())
	}
	if v.Framework != nil {
		add("framework", v.Framework.Name)
		add("framework_confidence", v.Framework.Confidence)
	}
	if v.Cloud != nil {
		add("source_ip", validIP(v.Cloud.SourceIP))
		add("principal", v.Cloud.Principal)
	}
	return out
}

func asffResources(v verdict.Verdict, partition, account, region string) []map[string]any {
	var out []map[string]any
	add := func(kind, id string, details map[string]any) {
		r := map[string]any{"Type": kind, "Id": id, "Partition": partition, "Region": region}
		if len(details) > 0 {
			r["Details"] = map[string]any{kind: details}
		}
		out = append(out, r)
	}
	if v.Cloud != nil {
		switch {
		case accessKeyRE.MatchString(v.Cloud.Credential):
			details := map[string]any{}
			if p := strings.TrimSpace(v.Cloud.Principal); p != "" {
				details["PrincipalName"] = clip(p, 256)
			}
			add("AwsIamAccessKey", "AWS::IAM::AccessKey:"+v.Cloud.Credential, details)
		case strings.TrimSpace(v.Cloud.Principal) != "":
			add("Other", clip(v.Cloud.Principal, 512), nil)
		}
	}
	if instanceRE.MatchString(v.Host.ID) {
		add("AwsEc2Instance", fmt.Sprintf("arn:%s:ec2:%s:%s:instance/%s", partition, region, account, v.Host.ID), nil)
	} else if id := said(v.Host.Name, v.Host.ID); strings.TrimSpace(id) != "" {
		add("Other", clip(id, 512), nil)
	}
	if v.Container != nil && strings.TrimSpace(v.Container.ID) != "" {
		details := map[string]any{}
		if strings.TrimSpace(v.Container.Name) != "" {
			details["Name"] = clip(v.Container.Name, 256)
		}
		if strings.TrimSpace(v.Container.Image) != "" {
			details["ImageName"] = clip(v.Container.Image, 256)
		}
		add("Container", clip(v.Container.ID, 512), details)
	}
	if len(out) == 0 {
		// At least one resource is required.
		add("Other", clip("syscadence/session/"+said(v.SessionID, "unknown"), 512), nil)
	}
	return out
}

func asffProcess(v verdict.Verdict) map[string]any {
	if v.Root == nil {
		return nil
	}
	out := map[string]any{}
	if name := strings.TrimSpace(v.Root.Name()); name != "" {
		out["Name"] = clip(name, 64)
	}
	if path := strings.TrimSpace(v.Root.Exe); path != "" {
		out["Path"] = clip(path, 512)
	}
	if v.Root.PID > 0 && v.Root.PID <= math.MaxInt32 {
		out["Pid"] = v.Root.PID
	}
	if v.Root.PPID > 0 && v.Root.PPID <= math.MaxInt32 {
		out["ParentPid"] = v.Root.PPID
	}
	if !v.Root.Start.IsZero() {
		out["LaunchedAt"] = v.Root.Start.UTC().Format(time.RFC3339)
	}
	return out
}
