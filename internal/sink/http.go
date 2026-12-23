package sink

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/theHabesa1/syscadence/internal/redact"
)

const (
	requestTimeout  = 30 * time.Second
	metadataTimeout = 5 * time.Second
	maxResponse     = 1 << 20 // more than any answer we read
	maxRedirects    = 3
)

// retryPolicy bounds the retries inside one Send. Longer outages are the
// queue's business.
type retryPolicy struct {
	attempts int
	base     time.Duration // pause before the second attempt, doubled each time
	max      time.Duration
	// maxRetryAfter is the longest pause a server can impose on a waiting Send.
	// If it asks for more, Send returns and the queue waits instead.
	maxRetryAfter time.Duration
	// also lists statuses that are temporary for one service only.
	also []int
}

var defaultRetry = retryPolicy{attempts: 4, base: time.Second, max: 20 * time.Second, maxRetryAfter: time.Minute}

// client sends requests that carry credentials.
type client struct {
	http  *http.Client
	retry retryPolicy
	now   func() time.Time
	sleep func(context.Context, time.Duration) error
}

func newClient() *client {
	return &client{
		http: &http.Client{
			Transport:     newTransport(http.ProxyFromEnvironment),
			CheckRedirect: sameHostOnly,
			Timeout:       requestTimeout,
		},
		retry: defaultRetry,
		now:   time.Now,
		sleep: sleep,
	}
}

// newMetadataClient returns a client for instance metadata services. It ignores
// proxy settings: a proxy would see the credentials, and it could only answer
// with those of its own host.
func newMetadataClient(also ...int) *client {
	c := newClient()
	c.http.Transport = newTransport(nil)
	c.http.Timeout = metadataTimeout
	c.retry.attempts = 3
	c.retry.also = also
	return c
}

func newTransport(proxy func(*http.Request) (*url.URL, error)) *http.Transport {
	return &http.Transport{
		Proxy:                 proxy,
		DialContext:           (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 20 * time.Second,
		IdleConnTimeout:       90 * time.Second,
		MaxIdleConns:          4,
		MaxIdleConnsPerHost:   2,
		ForceAttemptHTTP2:     true, // a custom TLS config turns it off otherwise
	}
}

// sameHostOnly follows a redirect only when it stays on the same scheme, host
// and port and keeps the method. Every request here carries a credential in a
// header, in the URL or as a signature, and net/http removes only some of them
// when the host changes. A 301 or 302 would also turn our POST into a GET and
// lose the verdicts without an error.
func sameHostOnly(req *http.Request, via []*http.Request) error {
	first := via[0]
	if len(via) > maxRedirects || req.Method != first.Method ||
		req.URL.Scheme != first.URL.Scheme || req.URL.Host != first.URL.Host {
		return http.ErrUseLastResponse
	}
	return nil
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// call describes one request and how to treat its failures.
type call struct {
	service string
	// build makes a fresh request for each attempt: signatures carry the time,
	// and a token can be renewed in between.
	build func(ctx context.Context) (*http.Request, error)
	// detail turns the body of an error answer into text for the operator. Nil
	// means the body is not shown.
	detail func(body []byte) string
	// renew is called once when the credential is refused. It drops the cached
	// credential so that build fetches a new one.
	renew func()
	// auth marks requests to token and credential endpoints.
	auth bool
	// judge may look closer at an error answer and adjust se. If it returns an
	// error, that ends the call at once and is returned as it is.
	judge func(se *StatusError, header http.Header, body []byte) error
}

// verdictOn wraps what judge returned, to keep it apart from a StatusError that
// can be retried.
type verdictOn struct{ err error }

func (v *verdictOn) Error() string { return v.err.Error() }

// response is a successful answer, read completely.
type response struct {
	header http.Header
	body   []byte
}

// do sends a request and retries temporary failures.
func (c *client) do(ctx context.Context, k call) (*response, error) {
	renewed := false
	for attempt := 1; ; attempt++ {
		req, err := k.build(ctx)
		if err != nil {
			return nil, err
		}
		res, err := c.once(req, k)
		if err == nil {
			return res, nil
		}
		if ctx.Err() != nil {
			return nil, fmt.Errorf("%s: %w", k.service, ctx.Err())
		}
		var final *verdictOn
		if errors.As(err, &final) {
			return nil, final.err
		}
		var se *StatusError
		if errors.As(err, &se) {
			if k.renew != nil && !renewed && (se.Code == http.StatusUnauthorized || se.Code == http.StatusForbidden) {
				renewed = true
				k.renew()
				continue
			}
			if !(se.transient || c.temporary(se.Code)) || se.RetryAfter > c.retry.maxRetryAfter {
				return nil, err
			}
		}
		if attempt >= c.retry.attempts {
			return nil, err
		}
		if err := c.sleep(ctx, max(c.backoff(attempt), retryAfter(err))); err != nil {
			return nil, fmt.Errorf("%s: %w", k.service, err)
		}
	}
}

func (c *client) once(req *http.Request, k call) (*response, error) {
	if req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", "syscadence")
	}
	res, err := c.http.Do(req)
	if err != nil {
		return nil, &netError{k.service, withoutURL(err)}
	}
	defer res.Body.Close()
	body, readErr := io.ReadAll(io.LimitReader(res.Body, maxResponse))
	if res.StatusCode >= 200 && res.StatusCode < 300 {
		// The status already says that the data was accepted. Callers that need
		// the body notice when it is cut off.
		return &response{header: res.Header, body: body}, nil
	}
	se := &StatusError{
		Service: k.service, Code: res.StatusCode, Auth: k.auth,
		RetryAfter: parseRetryAfter(res.Header.Get("Retry-After"), c.now()),
	}
	switch {
	case res.StatusCode >= 300 && res.StatusCode < 400:
		se.Detail = "redirect to another address refused"
	case readErr != nil:
	default:
		if k.judge != nil {
			if err := k.judge(se, res.Header, body); err != nil {
				return nil, &verdictOn{err}
			}
		}
		if k.detail != nil {
			// Clean first: a credential that is cut in half by the shortening would
			// not be found any more.
			se.Detail = k.detail([]byte(scrub(string(body), req)))
		}
	}
	return nil, se
}

// request builds a request with an optional body. Errors do not show the
// address.
func request(ctx context.Context, method string, u *url.URL, contentType string, body []byte) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, method, u.String(), bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("build request: %w", withoutURL(err))
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	return req, nil
}

func (c *client) temporary(code int) bool {
	return code == http.StatusTooManyRequests || code == http.StatusRequestTimeout || code >= 500 ||
		slices.Contains(c.retry.also, code)
}

// backoff doubles the pause and randomises its second half, so that many
// sensors do not come back at the same moment.
func (c *client) backoff(attempt int) time.Duration {
	return jittered(c.retry.base, c.retry.max, attempt)
}

func jittered(base, limit time.Duration, attempt int) time.Duration {
	d := limit
	if shift := attempt - 1; shift < 16 && base<<shift < limit {
		d = base << shift
	}
	half := d / 2
	if half <= 0 {
		return d
	}
	return half + rand.N(half+1)
}

// parseRetryAfter reads both forms of the header, seconds and an HTTP date.
func parseRetryAfter(h string, now time.Time) time.Duration {
	h = strings.TrimSpace(h)
	if h == "" {
		return 0
	}
	const most = 24 * time.Hour
	if secs, err := strconv.ParseInt(h, 10, 64); err == nil {
		if secs <= 0 {
			return 0
		}
		return time.Duration(min(secs, int64(most/time.Second))) * time.Second
	}
	if t, err := http.ParseTime(h); err == nil {
		return min(max(t.Sub(now), 0), most)
	}
	return 0
}

// excerpt makes an error body readable and safe to print.
func excerpt(body []byte) string {
	if len(body) > 4096 {
		body = body[:4096]
	}
	return redact.Evidence(strings.TrimSpace(string(body)), 300)
}

// scrub removes the credentials of req from text that the server sent back.
func scrub(s string, req *http.Request) string {
	for _, h := range []string{"Authorization", "X-Amz-Security-Token", "X-Aws-Ec2-Metadata-Token"} {
		v := req.Header.Get(h)
		if _, after, ok := strings.Cut(v, " "); ok {
			v = after
		}
		if len(v) >= 4 {
			s = strings.ReplaceAll(s, v, hidden)
		}
	}
	return s
}

// hostPolicy says for which hosts plain HTTP is allowed.
type hostPolicy int

const (
	// receiver allows HTTP for loopback only.
	receiver hostPolicy = iota
	// credentialSource also allows the link-local metadata addresses, which
	// offer nothing but HTTP.
	credentialSource
)

var metadataHosts = map[string]bool{
	"169.254.169.254": true, // AWS, Azure and Google instance metadata
	"169.254.170.2":   true, // ECS task credentials
	"169.254.170.23":  true, // EKS Pod Identity
	"fd00:ec2::254":   true, // AWS instance metadata over IPv6
	"fd00:ec2::23":    true, // EKS Pod Identity over IPv6
}

// parseURL validates an address that comes from configuration. Its errors do
// not repeat the address, which may be a secret.
func parseURL(raw string, policy hostPolicy) (*url.URL, error) {
	u, err := url.Parse(raw)
	switch {
	case err != nil || u.Host == "" || u.Hostname() == "" || u.Opaque != "":
		return nil, errors.New("is not a valid URL")
	case u.User != nil:
		return nil, errors.New("must not contain a user name or password")
	case u.Fragment != "":
		return nil, errors.New("must not contain a fragment")
	}
	switch u.Scheme {
	case "https":
		return u, nil
	case "http":
		host := strings.ToLower(u.Hostname())
		if isLoopback(host) || (policy == credentialSource && metadataHosts[host]) {
			return u, nil
		}
		return nil, errors.New("must use https")
	}
	return nil, errors.New("must be an https URL")
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}
