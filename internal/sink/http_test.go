package sink

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func get(c *client, url string, detail func([]byte) string) (*response, error) {
	return c.do(context.Background(), call{service: "test", detail: detail, build: func(ctx context.Context) (*http.Request, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, strings.NewReader("{}"))
		if err == nil {
			req.Header.Set("Authorization", "Bearer token-0123456789")
		}
		return req, err
	}})
}

func TestRetriesTemporaryFailuresOnly(t *testing.T) {
	for _, tc := range []struct {
		code, want int // want is the number of requests
	}{{503, 4}, {500, 4}, {429, 4}, {408, 4}, {400, 1}, {404, 1}, {413, 1}} {
		srv := newServer(t, status(tc.code))
		c, _ := testClient(t)
		_, err := get(c, srv.URL, nil)
		var se *StatusError
		if !errors.As(err, &se) || se.Code != tc.code {
			t.Errorf("%d: got %v", tc.code, err)
		}
		if n := len(srv.requests()); n != tc.want {
			t.Errorf("%d: %d requests, want %d", tc.code, n, tc.want)
		}
	}
}

func TestRetryAfterIsHonoured(t *testing.T) {
	srv := newServer(t, func(n int, _ received, w http.ResponseWriter) {
		if n == 1 {
			w.Header().Set("Retry-After", "37")
			w.WriteHeader(http.StatusTooManyRequests)
		}
	})
	c, p := testClient(t)
	if _, err := get(c, srv.URL, nil); err != nil {
		t.Fatal(err)
	}
	if got := p.all(); len(got) != 1 || got[0] != 37*time.Second {
		t.Errorf("pauses %v, want 37s", got)
	}
}

func TestLongRetryAfterIsLeftToTheQueue(t *testing.T) {
	srv := newServer(t, func(_ int, _ received, w http.ResponseWriter) {
		w.Header().Set("Retry-After", "3600")
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	c, p := testClient(t)
	_, err := get(c, srv.URL, nil)
	if retryAfter(err) != time.Hour || len(srv.requests()) != 1 || len(p.all()) != 0 {
		t.Errorf("err %v, %d requests, pauses %v", err, len(srv.requests()), p.all())
	}
}

func TestParseRetryAfter(t *testing.T) {
	for in, want := range map[string]time.Duration{
		"": 0, "5": 5 * time.Second, " 7 ": 7 * time.Second, "-3": 0, "soon": 0,
		"99999999999": 24 * time.Hour, "99999999999999999999999": 0,
		testTime.Add(time.Minute).Format(http.TimeFormat):  time.Minute,
		testTime.Add(-time.Minute).Format(http.TimeFormat): 0,
	} {
		if got := parseRetryAfter(in, testTime); got != want {
			t.Errorf("%q: %v, want %v", in, got, want)
		}
	}
}

func TestBackoffGrowsAndIsBounded(t *testing.T) {
	for attempt := 1; attempt < 80; attempt++ {
		d := jittered(time.Second, 20*time.Second, attempt)
		full := 20 * time.Second
		if attempt <= 5 {
			full = min(full, time.Second<<(attempt-1))
		}
		if d < full/2 || d > full {
			t.Errorf("attempt %d: %v is outside [%v, %v]", attempt, d, full/2, full)
		}
	}
}

func TestContextEndsRetries(t *testing.T) {
	srv := newServer(t, status(503))
	c, _ := testClient(t)
	ctx, cancel := context.WithCancel(context.Background())
	c.sleep = func(context.Context, time.Duration) error { cancel(); return ctx.Err() }
	_, err := c.do(ctx, call{service: "test", build: func(ctx context.Context) (*http.Request, error) {
		return http.NewRequestWithContext(ctx, http.MethodGet, srv.URL, nil)
	}})
	if !errors.Is(err, context.Canceled) || errors.Is(err, ErrRejected) || len(srv.requests()) != 1 {
		t.Errorf("err %v after %d requests", err, len(srv.requests()))
	}
}

// A redirect must not carry the token to another host, and must not turn a POST
// into a GET that looks like a success.
func TestRedirects(t *testing.T) {
	other := newServer(t, status(200))
	for _, tc := range []struct {
		name, target string
		code         int
		ok           bool
	}{
		{"another host", other.URL, http.StatusTemporaryRedirect, false},
		{"method change", "/moved", http.StatusFound, false},
		{"same host", "/moved", http.StatusTemporaryRedirect, true},
	} {
		srv := newServer(t, func(_ int, r received, w http.ResponseWriter) {
			if r.path != "/moved" {
				w.Header().Set("Location", tc.target)
				w.WriteHeader(tc.code)
			}
		})
		c, _ := testClient(t)
		_, err := get(c, srv.URL+"/first", nil)
		if (err == nil) != tc.ok {
			t.Errorf("%s: err %v", tc.name, err)
		}
	}
	if n := len(other.requests()); n != 0 {
		t.Errorf("the other host received %d requests", n)
	}
}

func TestErrorsHideCredentials(t *testing.T) {
	// The receiver repeats the token, as some proxies do on their error pages.
	srv := newServer(t, func(_ int, r received, w http.ResponseWriter) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("denied for " + r.header.Get("Authorization") + "\x1b[31m"))
	})
	c, _ := testClient(t)
	_, err := get(c, srv.URL, excerpt)
	mustNotContain(t, err, "token-0123456789", "\x1b")
	if !strings.Contains(err.Error(), "denied for") {
		t.Errorf("the reason is missing: %v", err)
	}

	// net/http puts the address into its errors.
	dead := httptest.NewServer(http.NotFoundHandler())
	dead.Close()
	_, err = get(c, dead.URL+"/hooks/very-secret-path", nil)
	mustNotContain(t, err, "very-secret-path")
}

func TestProxyIsNotUsedForMetadata(t *testing.T) {
	tr, ok := newMetadataClient().http.Transport.(*http.Transport)
	if !ok || tr.Proxy != nil {
		t.Error("the metadata client must not use a proxy")
	}
	if tr.TLSClientConfig.MinVersion < 0x0303 {
		t.Error("TLS 1.2 is the minimum")
	}
}

func TestParseURL(t *testing.T) {
	for _, tc := range []struct {
		raw    string
		policy hostPolicy
		ok     bool
	}{
		{"https://example.com/hook", receiver, true},
		{"http://127.0.0.1:8080/hook", receiver, true},
		{"http://[::1]/hook", receiver, true},
		{"http://localhost/hook", receiver, true},
		{"http://example.com/hook", receiver, false},
		{"http://localhost.example.com/", receiver, false},
		{"http://169.254.169.254/", receiver, false},
		{"http://169.254.169.254/", credentialSource, true},
		{"http://169.254.170.23/v1/credentials", credentialSource, true},
		{"http://169.254.1.1/", credentialSource, false},
		{"https://user:pw@example.com/", receiver, false},
		{"https://example.com/#x", receiver, false},
		{"ftp://example.com/", receiver, false},
		{"https:example.com", receiver, false},
		{"https://", receiver, false},
		{"", receiver, false},
		{"https://example.com/%zz-secret", receiver, false},
	} {
		_, err := parseURL(tc.raw, tc.policy)
		if (err == nil) != tc.ok {
			t.Errorf("%q: %v", tc.raw, err)
		}
		if err != nil && strings.Contains(err.Error(), "example.com") {
			t.Errorf("the error repeats the address: %v", err)
		}
	}
}

func TestSecretDoesNotPrint(t *testing.T) {
	s := secret("hunter2-hunter2")
	text, err := s.MarshalText()
	if err != nil {
		t.Fatal(err)
	}
	keys := awsKeys{id: "id", secret: s, session: s}
	conf := Config{Type: "rapid7", URL: "https://example.com/hunter2"}
	for _, out := range []string{
		s.String(), s.GoString(), string(text), fmt.Sprintf("%v %+v %#v %s", s, s, s, s),
		fmt.Sprintf("%v %+v %#v", keys, keys, keys), fmt.Sprintf("%v %+v %#v", conf, conf, conf),
	} {
		if strings.Contains(out, "hunter2") {
			t.Errorf("shown: %q", out)
		}
	}
}
