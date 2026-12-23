package sink

import (
	"context"
	"net/http"
	"net/url"

	"github.com/theHabesa1/syscadence/internal/verdict"
)

// Limits of the InsightIDR Custom Logs webhook: 10 MB per request and 100,000
// characters per event (https://docs.rapid7.com/insightidr/custom-logs/). We
// count bytes, of which there are never fewer than characters.
const (
	rapid7Body  = 10_000_000
	rapid7Event = 100_000
)

// The generic webhook has no documented limits. These suit common receivers.
const (
	webhookBody  = 1_000_000
	webhookEvent = 250_000
)

// webhookSink posts a JSON array of verdicts. The text of error answers is not
// shown: a receiver whose address is the credential may repeat that address.
type webhookSink struct {
	name     string
	client   *client
	url      *url.URL // never printed: it can be the credential itself
	token    secret   // optional bearer token
	env      envelope
	maxEvent int
}

func newRapid7(name string, c *client, u *url.URL) *webhookSink {
	return &webhookSink{
		name: name, client: c, url: u, maxEvent: rapid7Event,
		env: envelope{open: "[", close: "]", maxItems: 1000, maxBytes: rapid7Body},
	}
}

func newWebhook(name string, c *client, u *url.URL, token secret) *webhookSink {
	return &webhookSink{
		name: name, client: c, url: u, token: token, maxEvent: webhookEvent,
		env: envelope{open: "[", close: "]", maxItems: 500, maxBytes: webhookBody},
	}
}

func (s *webhookSink) Name() string { return s.name }

func (s *webhookSink) Send(ctx context.Context, batch []verdict.Verdict) error {
	chunks, failed := s.env.split(len(batch), func(i int) ([]byte, error) {
		_, data, err := fit(batch[i], s.maxEvent)
		return data, err
	})
	return sendChunks(ctx, len(batch), chunks, failed, func(ctx context.Context, c *chunk) error {
		body := c.body()
		_, err := s.client.do(ctx, call{service: s.name, build: func(ctx context.Context) (*http.Request, error) {
			req, err := request(ctx, http.MethodPost, s.url, "application/json", body)
			if err == nil && s.token != "" {
				req.Header.Set("Authorization", "Bearer "+string(s.token))
			}
			return req, err
		}})
		return err
	})
}
