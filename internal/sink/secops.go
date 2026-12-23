package sink

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/theHabesa1/syscadence/internal/event"
	"github.com/theHabesa1/syscadence/internal/verdict"
)

// events:import documents no size limit. The older ingestion methods stop at
// 4 MB; we stay well below that.
const (
	secopsBody  = 1_000_000
	secopsItems = 100
	secopsEvent = 60_000

	// SecOpsVendor and SecOpsEventType are what YARA-L rules match on:
	// metadata.vendor_name and metadata.product_event_type.
	SecOpsVendor    = "Syscadence"
	SecOpsEventType = "agent_verdict"
)

type secopsSink struct {
	name   string
	client *client
	url    *url.URL
	tokens *cache[secret]
}

func newSecOps(name string, c *client, api *url.URL, project, location, instance string, tokens *cache[secret]) *secopsSink {
	u := api.JoinPath("v1/projects", project, "locations", location, "instances", instance, "events:import")
	return &secopsSink{name: name, client: c, url: u, tokens: tokens}
}

func (s *secopsSink) Name() string { return s.name }

func (s *secopsSink) Send(ctx context.Context, batch []verdict.Verdict) error {
	env := envelope{open: `{"inlineSource":{"events":[`, close: "]}}", maxItems: secopsItems, maxBytes: secopsBody}
	chunks, failed := env.split(len(batch), func(i int) ([]byte, error) {
		v, _, err := fit(batch[i], secopsEvent)
		if err != nil {
			return nil, err
		}
		data, err := marshal(map[string]any{"udm": UDM(v)})
		if err != nil {
			return nil, unencodable(err)
		}
		return data, nil
	})
	return sendChunks(ctx, len(batch), chunks, failed, func(ctx context.Context, c *chunk) error {
		body := c.body()
		_, err := s.client.do(ctx, call{
			service: s.name, detail: googleDetail, renew: s.tokens.drop,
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

var udmSeverity = map[verdict.Severity]string{
	verdict.Informational: "INFORMATIONAL",
	verdict.Low:           "LOW",
	verdict.Medium:        "MEDIUM",
	verdict.High:          "HIGH",
	verdict.Critical:      "CRITICAL",
}

// UDM converts a verdict into a Google SecOps event.
//
// One invalid field makes SecOps refuse the whole request, so only fields whose
// meaning is documented are used and addresses are checked. Everything specific
// to us goes into security_result.detection_fields under the names of the
// verdict's JSON form.
func UDM(v verdict.Verdict) map[string]any {
	metadata := map[string]any{
		"eventTimestamp":   emitted(v).Format(time.RFC3339Nano),
		"eventType":        "GENERIC_EVENT",
		"vendorName":       SecOpsVendor,
		"productName":      SecOpsVendor,
		"productEventType": SecOpsEventType,
		"productLogId":     revisionKey(v),
	}
	put(metadata, "productVersion", v.Version)
	put(metadata, "description", clip(v.Title, 500))

	principal, target := map[string]any{}, map[string]any{}
	put(principal, "hostname", v.Host.Name)
	ip := validIP(v.Host.IP)
	if v.Cloud != nil {
		if source := validIP(v.Cloud.SourceIP); source != "" {
			ip = source
		}
		if v.Cloud.Principal != "" {
			principal["user"] = map[string]any{"userid": v.Cloud.Principal}
		}
		put(target, "application", v.Cloud.Service)
	}
	if ip != "" {
		principal["ip"] = []string{ip}
	}
	if v.Root != nil {
		// SCAN_PROCESS requires the scanned process in target.process.
		metadata["eventType"] = "SCAN_PROCESS"
		target["process"] = udmProcess(v.Root)
		if v.Root.User != "" {
			target["user"] = map[string]any{"userid": v.Root.User}
		}
	}

	result := map[string]any{
		"summary":         clip(v.Title, 500),
		"description":     clip(v.Summary, 4000),
		"riskScore":       v.Score,
		"detectionFields": detectionFields(v),
	}
	put(result, "severity", udmSeverity[v.Severity])

	udm := map[string]any{"metadata": metadata, "securityResult": []any{result}}
	if len(principal) > 0 {
		udm["principal"] = principal
	}
	if len(target) > 0 {
		udm["target"] = target
	}
	return udm
}

func udmProcess(p *event.Process) map[string]any {
	out := map[string]any{"pid": strconv.FormatUint(uint64(p.PID), 10)}
	put(out, "commandLine", p.CommandLine())
	if path := rootProgram(p); path != "" {
		out["file"] = map[string]any{"fullPath": path}
	}
	return out
}

// detectionFields lists the parts of a verdict that rules and searches need.
// Values are never empty.
func detectionFields(v verdict.Verdict) []map[string]string {
	var out []map[string]string
	add := func(key, value string) {
		if value != "" {
			out = append(out, map[string]string{"key": key, "value": clip(value, 2000)})
		}
	}
	add("verdict_id", v.ID)
	add("revision", strconv.Itoa(v.Revision))
	add("session_id", v.SessionID)
	add("class", string(v.Class))
	add("severity", string(v.Severity))
	add("score", strconv.Itoa(v.Score))
	add("agent_score", strconv.Itoa(v.AgentScore))
	add("offensive_score", strconv.Itoa(v.OffensiveScore))
	add("host_id", v.Host.ID)
	add("host_role", v.HostRole)
	if v.Framework != nil {
		add("framework", v.Framework.Name)
		add("framework_confidence", v.Framework.Confidence)
	}
	if v.Container != nil {
		add("container_id", v.Container.ID)
		add("container_image", v.Container.Image)
	}
	if v.Cloud != nil {
		add("cloud_provider", v.Cloud.Provider)
		add("cloud_account", v.Cloud.Account)
		add("cloud_credential", v.Cloud.Credential)
	}
	for _, s := range v.Signals {
		add("signal", s.ID)
	}
	add("attack", strings.Join(v.Attack, ","))
	if v.Metrics.Commands > 0 {
		add("commands", strconv.Itoa(v.Metrics.Commands))
		add("think_gap_p50_ms", strconv.FormatInt(v.Metrics.ThinkGapP50Ms, 10))
		add("think_gap_p90_ms", strconv.FormatInt(v.Metrics.ThinkGapP90Ms, 10))
	}
	return out
}
