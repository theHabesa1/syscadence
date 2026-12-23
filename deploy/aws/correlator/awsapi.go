package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"strings"
	"time"
)

// maxAnswer bounds the answers that are read. A DynamoDB page holds at most 1 MB
// of data, and JSON escaping makes it larger.
const maxAnswer = 16 << 20

// awsClient sends signed requests to AWS services in one Region.
type awsClient struct {
	http   *http.Client
	creds  credentials
	region string
	// endpoint returns the base URL of a service, without a trailing slash.
	endpoint func(service string) string
	now      func() time.Time
	pause    func(ctx context.Context, d time.Duration) error
}

func newClient(creds credentials, region, suffix string) *awsClient {
	return &awsClient{
		http: &http.Client{Timeout: 10 * time.Second}, creds: creds, region: region,
		endpoint: func(service string) string { return "https://" + service + "." + region + "." + suffix },
		now:      time.Now, pause: pause,
	}
}

func pause(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// apiError is an answer other than 2xx. It holds the error name only: a message
// can repeat parts of the request.
type apiError struct {
	service string
	status  int
	code    string
}

func (e *apiError) Error() string {
	return fmt.Sprintf("%s: HTTP %d %s", e.service, e.status, e.code)
}

func (e *apiError) temporary() bool {
	switch e.code {
	case "ProvisionedThroughputExceededException", "ThrottlingException", "RequestLimitExceeded",
		"TooManyRequestsException", "LimitExceededException", "Throttling", "KMSThrottling", "InternalServerError":
		return true
	}
	return e.status >= 500 || e.status == http.StatusTooManyRequests
}

// rejected reports that the receiver will never take this content. Other errors,
// such as a missing permission or a service that is not enabled, can be repaired
// while the verdict waits.
func (e *apiError) rejected() bool {
	switch e.code {
	case "InvalidInput", "InvalidInputException", "ValidationException", "InvalidParameter", "ParameterValueInvalid":
		return e.service != "dynamodb"
	}
	return false
}

type request struct {
	service     string
	path        string
	contentType string
	target      string // X-Amz-Target, for JSON services
	body        []byte
}

// do sends the request, up to four times when the failure may pass.
func (c *awsClient) do(ctx context.Context, r request) ([]byte, error) {
	for attempt := 0; ; attempt++ {
		out, err := c.once(ctx, r)
		if err == nil {
			return out, nil
		}
		var api *apiError
		if errors.As(err, &api) && !api.temporary() || attempt == 3 || ctx.Err() != nil {
			return nil, err
		}
		base := 100 * time.Millisecond << attempt
		if c.pause(ctx, base/2+rand.N(base)) != nil {
			return nil, err
		}
	}
}

func (c *awsClient) once(ctx context.Context, r request) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint(r.service)+r.path, bytes.NewReader(r.body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", r.contentType)
	if r.target != "" {
		req.Header.Set("X-Amz-Target", r.target)
	}
	sign(req, r.body, c.creds, c.region, r.service, c.now())
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", r.service, err)
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer+1))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", r.service, err)
	}
	if len(out) > maxAnswer {
		return nil, fmt.Errorf("%s: the answer is larger than %d bytes", r.service, maxAnswer)
	}
	if resp.StatusCode/100 != 2 {
		return nil, &apiError{service: r.service, status: resp.StatusCode, code: errorCode(resp.Header, out)}
	}
	return out, nil
}

// errorCode finds the error name. JSON services put it into "__type" or into a
// header, older ones into an XML element.
func errorCode(h http.Header, body []byte) string {
	code := h.Get("X-Amzn-Errortype")
	if code == "" {
		var e struct {
			Type string `json:"__type"`
			Code string `json:"code"`
		}
		if json.Unmarshal(body, &e) == nil {
			code = e.Type
			if code == "" {
				code = e.Code
			}
		} else if _, rest, ok := strings.Cut(string(body), "<Code>"); ok {
			code, _, _ = strings.Cut(rest, "</Code>")
		}
	}
	// "com.amazonaws.dynamodb.v20120810#Name" or "Name:http://..."
	if i := strings.LastIndexByte(code, '#'); i >= 0 {
		code = code[i+1:]
	}
	code, _, _ = strings.Cut(code, ":")
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' {
			return r
		}
		return -1
	}, code[:min(len(code), 80)])
}
