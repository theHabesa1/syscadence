package sink

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"time"

	"github.com/theHabesa1/syscadence/internal/redact"
	"github.com/theHabesa1/syscadence/internal/verdict"
)

// Limits of entries.write: 10 MB per request and 256 KiB per entry, measured on
// Google's internal encoding (https://docs.cloud.google.com/logging/quotas). We
// stay below both, because our count is of the JSON form.
const (
	loggingBody  = 9_000_000
	loggingEntry = 200_000

	loggingAPI = "https://logging.googleapis.com"
	// LoggingLogID is the last part of the log name in Google Cloud Logging.
	LoggingLogID = "syscadence-verdicts"
)

type gcpLoggingSink struct {
	name    string
	client  *client
	url     *url.URL
	project string
	tokens  *cache[secret]
}

func newGCPLogging(name string, c *client, api *url.URL, project string, tokens *cache[secret]) *gcpLoggingSink {
	return &gcpLoggingSink{name: name, client: c, url: api.JoinPath("v2/entries:write"), project: project, tokens: tokens}
}

func (s *gcpLoggingSink) Name() string { return s.name }

func (s *gcpLoggingSink) Send(ctx context.Context, batch []verdict.Verdict) error {
	head, err := marshal(map[string]any{
		"logName":  "projects/" + s.project + "/logs/" + LoggingLogID,
		"resource": map[string]any{"type": "global", "labels": map[string]any{"project_id": s.project}},
		// Valid entries are kept when others in the request are not.
		"partialSuccess": true,
	})
	if err != nil {
		return unencodable(err)
	}
	env := envelope{open: string(head[:len(head)-1]) + `,"entries":[`, close: "]}", maxItems: 500, maxBytes: loggingBody}
	now := s.client.now()
	chunks, failed := env.split(len(batch), func(i int) ([]byte, error) {
		v, _, err := fit(batch[i], loggingEntry)
		if err != nil {
			return nil, err
		}
		data, err := marshal(logEntry(v, now))
		if err != nil {
			return nil, unencodable(err)
		}
		return data, nil
	})
	return sendChunks(ctx, len(batch), chunks, failed, func(ctx context.Context, c *chunk) error {
		body := c.body()
		_, err := s.client.do(ctx, call{
			service: s.name, detail: googleDetail, renew: s.tokens.drop,
			judge: func(se *StatusError, _ http.Header, body []byte) error {
				return partialEntries(s.name, len(c.items), body)
			},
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

var loggingSeverity = map[verdict.Severity]string{
	verdict.Informational: "INFO",
	verdict.Low:           "NOTICE",
	verdict.Medium:        "WARNING",
	verdict.High:          "ERROR",
	verdict.Critical:      "CRITICAL",
}

// logEntry wraps a verdict. The payload keeps the field names of the verdict,
// so filters read jsonPayload.class, jsonPayload.score and so on.
func logEntry(v verdict.Verdict, now time.Time) map[string]any {
	severity, ok := loggingSeverity[v.Severity]
	if !ok {
		severity = "DEFAULT"
	}
	entry := map[string]any{
		"severity":    severity,
		"insertId":    revisionKey(v),
		"jsonPayload": v,
	}
	// Logging rejects entries more than a day ahead and does not store entries
	// older than 30 days. Such a verdict gets the time of arrival instead, and
	// its own times stay in the payload. Duplicates are found by insertId only
	// among entries with the same timestamp, so it is set whenever possible.
	at := emitted(v)
	if at.After(now.Add(-29*24*time.Hour)) && at.Before(now.Add(23*time.Hour)) {
		entry["timestamp"] = at.Format(time.RFC3339Nano)
	}
	return entry
}

// partialEntries reads the per-entry errors of a request with partialSuccess.
// Without any, it returns nil: then no entry was written.
func partialEntries(service string, sent int, body []byte) error {
	var g googleError
	if json.Unmarshal(body, &g) != nil {
		return nil
	}
	var items []ItemError
	for _, d := range g.Error.Details {
		for key, e := range d.Entries {
			i, err := strconv.Atoi(key)
			if err != nil || i < 0 || i >= sent {
				continue
			}
			kind := errItem
			if e.Code == 3 || e.Code == 11 { // INVALID_ARGUMENT, OUT_OF_RANGE
				kind = ErrRejected
			}
			items = append(items, ItemError{i, fmt.Errorf("%s: %w: code %d %s", service, kind, e.Code, redact.Evidence(e.Message, 200))})
		}
	}
	if len(items) == 0 {
		return nil
	}
	slices.SortFunc(items, func(a, b ItemError) int { return a.Index - b.Index })
	return partial(sent, items)
}
