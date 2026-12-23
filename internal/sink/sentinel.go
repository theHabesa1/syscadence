package sink

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/theHabesa1/syscadence/internal/event"
	"github.com/theHabesa1/syscadence/internal/verdict"
)

// Limits of the Logs Ingestion API: 1 MB per call and 64 KB per field
// (https://learn.microsoft.com/en-us/azure/azure-monitor/fundamentals/service-limits).
// The whole verdict goes into one field, Raw, so a verdict that fits there fits
// everywhere.
const (
	sentinelBody  = 1_000_000
	sentinelField = 60_000

	// SentinelStream is the input stream of our data collection rule.
	SentinelStream = "Custom-SyscadenceVerdicts"
)

type sentinelSink struct {
	name   string
	client *client
	url    *url.URL
	tokens *cache[secret]
}

func newSentinel(name string, c *client, endpoint *url.URL, dcr, stream string, tokens *cache[secret]) *sentinelSink {
	u := endpoint.JoinPath("dataCollectionRules", dcr, "streams", stream)
	u.RawQuery = "api-version=2023-01-01"
	return &sentinelSink{name: name, client: c, url: u, tokens: tokens}
}

func (s *sentinelSink) Name() string { return s.name }

func (s *sentinelSink) Send(ctx context.Context, batch []verdict.Verdict) error {
	env := envelope{open: "[", close: "]", maxItems: 500, maxBytes: sentinelBody}
	chunks, failed := env.split(len(batch), func(i int) ([]byte, error) {
		v, _, err := fit(batch[i], sentinelField)
		if err != nil {
			return nil, err
		}
		data, err := marshal(SentinelRecord(v))
		if err != nil {
			return nil, unencodable(err)
		}
		return data, nil
	})
	return sendChunks(ctx, len(batch), chunks, failed, func(ctx context.Context, c *chunk) error {
		body := c.body()
		_, err := s.client.do(ctx, call{
			service: s.name, detail: excerpt, renew: s.tokens.drop,
			build: func(ctx context.Context) (*http.Request, error) {
				req, err := request(ctx, http.MethodPost, s.url, "application/json", body)
				if err != nil {
					return nil, err
				}
				return req, bearer(ctx, req, s.tokens)
			},
		})
		return err
	})
}

// SentinelRecord flattens a verdict into the columns of the table
// SyscadenceVerdicts_CL. Every column is always present, so that the table, the
// data collection rule and this function can be compared; unknown text is empty
// and unknown times are null. Raw holds the complete verdict.
func SentinelRecord(v verdict.Verdict) map[string]any {
	root := v.Root
	if root == nil {
		root = &event.Process{}
	}
	pid := ""
	if v.Root != nil {
		pid = strconv.FormatUint(uint64(root.PID), 10)
	}
	var (
		container event.Container
		cloud     event.Cloud
		framework verdict.Framework
	)
	if root.Container != nil {
		container = *root.Container
	}
	if v.Container != nil {
		container = *v.Container
	}
	if v.Cloud != nil {
		cloud = *v.Cloud
	}
	if v.Framework != nil {
		framework = *v.Framework
	}
	signals, techniques := v.Signals, v.Attack
	if signals == nil {
		signals = []verdict.Signal{}
	}
	if techniques == nil {
		techniques = []string{}
	}
	return map[string]any{
		"TimeGenerated":       emitted(v).Format(time.RFC3339Nano),
		"VerdictId":           v.ID,
		"Revision":            v.Revision,
		"SessionId":           v.SessionID,
		"Class":               string(v.Class),
		"VerdictSeverity":     string(v.Severity),
		"Score":               v.Score,
		"AgentScore":          v.AgentScore,
		"OffensiveScore":      v.OffensiveScore,
		"Title":               v.Title,
		"Summary":             v.Summary,
		"FirstSeen":           timeOrNil(v.FirstSeen),
		"LastSeen":            timeOrNil(v.LastSeen),
		"HostName":            v.Host.Name,
		"HostId":              v.Host.ID,
		"HostIp":              v.Host.IP,
		"HostRole":            v.HostRole,
		"RootProcess":         rootProgram(root),
		"RootCommandLine":     root.CommandLine(),
		"RootPid":             pid,
		"ContainerId":         container.ID,
		"ContainerImage":      container.Image,
		"CloudProvider":       cloud.Provider,
		"CloudAccount":        cloud.Account,
		"CloudPrincipal":      cloud.Principal,
		"CloudCredential":     cloud.Credential,
		"CloudSourceIp":       cloud.SourceIP,
		"Framework":           framework.Name,
		"FrameworkConfidence": framework.Confidence,
		"Signals":             signals,
		"Techniques":          techniques,
		"Metrics":             v.Metrics,
		"SensorVersion":       v.Version,
		"Raw":                 v,
	}
}

// rootProgram prefers the full path: "/tmp/.x/python3" says more than "python3".
func rootProgram(p *event.Process) string {
	if p.Exe != "" {
		return p.Exe
	}
	if p.Comm != "" {
		return p.Comm
	}
	return p.Name()
}

func timeOrNil(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return t.UTC().Format(time.RFC3339Nano)
}
