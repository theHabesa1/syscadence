package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

type answer struct{ path, body, attempt string }

// invoke runs one invocation against a fake runtime interface.
func invoke(t *testing.T, payload string, h handler) answer {
	t.Helper()
	var got answer
	mux := http.NewServeMux()
	mux.HandleFunc("GET /2018-06-01/runtime/invocation/next", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Lambda-Runtime-Aws-Request-Id", "req-1")
		w.Header().Set("Lambda-Runtime-Invocation-Id", "try-1")
		w.Header().Set("Lambda-Runtime-Deadline-Ms", strconv.FormatInt(time.Now().Add(30*time.Second).UnixMilli(), 10))
		_, _ = io.WriteString(w, payload)
	})
	mux.HandleFunc("POST /", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		got = answer{r.URL.Path, string(body), r.Header.Get("Lambda-Runtime-Invocation-Id")}
		w.WriteHeader(http.StatusAccepted)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	if err := newRuntime(strings.TrimPrefix(srv.URL, "http://")).once(context.Background(), h); err != nil {
		t.Fatal(err)
	}
	return got
}

func TestRuntimeAnswers(t *testing.T) {
	got := invoke(t, `{"a":1}`, func(ctx context.Context, payload []byte) (any, error) {
		if string(payload) != `{"a":1}` {
			t.Errorf("payload = %s", payload)
		}
		if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) > 29500*time.Millisecond {
			t.Error("the deadline leaves no time to report a failure")
		}
		return batchResponse{Failures: []batchFailure{}}, nil
	})
	if got.path != "/2018-06-01/runtime/invocation/req-1/response" || got.body != `{"batchItemFailures":[]}` || got.attempt != "try-1" {
		t.Errorf("answer = %+v", got)
	}
}

func TestRuntimeReportsErrorsAndPanics(t *testing.T) {
	got := invoke(t, "x", func(context.Context, []byte) (any, error) { return nil, errors.New("broken") })
	if !strings.HasSuffix(got.path, "/req-1/error") || !strings.Contains(got.body, `"errorMessage":"broken"`) {
		t.Errorf("answer = %+v", got)
	}
	got = invoke(t, "x", func(context.Context, []byte) (any, error) { panic("secret input") })
	if !strings.HasSuffix(got.path, "/req-1/error") || strings.Contains(got.body, "secret input") {
		t.Errorf("answer = %+v", got)
	}
}

func TestRuntimeStopsWhenTheInterfaceFails(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	err := newRuntime(strings.TrimPrefix(srv.URL, "http://")).run(context.Background(), nil)
	if err == nil || !strings.Contains(err.Error(), "404") {
		t.Errorf("err = %v", err)
	}
}

func environment(change map[string]string) func(string) string {
	env := map[string]string{
		"AWS_REGION": "eu-west-1", "AWS_ACCESS_KEY_ID": exampleCredentials.accessKey, "AWS_SECRET_ACCESS_KEY": exampleCredentials.secretKey,
		"AWS_SESSION_TOKEN": "t", "TABLE": "sessions", "ACCOUNT_ID": "111122223333", "PARTITION": "aws", "URL_SUFFIX": "amazonaws.com",
		"TOPIC": "arn:aws:sns:eu-west-1:111122223333:x", "SECURITY_HUB": "true", "CLOUD_CONFIG": "", "NOTIFY_FROM": "",
	}
	for k, v := range change {
		env[k] = v
	}
	return func(name string) string { return env[name] }
}

func TestConfigure(t *testing.T) {
	log := slog.New(slog.DiscardHandler)
	c, err := configure(environment(map[string]string{
		"CLOUD_CONFIG": `{window: 20m, allow_principals: [{pattern: 'arn:aws:sts::111122223333:assumed-role/Scan/.*', reason: scanner}]}`,
	}), log)
	if err != nil {
		t.Fatal(err)
	}
	if c.store.window != 20*time.Minute || len(c.cfg.AllowPrincipals) != 1 || c.cfg.MaxEvents != 2000 || !c.cfg.ReportAgentActivity {
		t.Errorf("config = %+v", c.cfg)
	}
	if got := c.store.client.endpoint("dynamodb"); got != "https://dynamodb.eu-west-1.amazonaws.com" {
		t.Errorf("endpoint = %s", got)
	}
	for name, change := range map[string]map[string]string{
		"no table":        {"TABLE": ""},
		"no credentials":  {"AWS_SECRET_ACCESS_KEY": ""},
		"unknown key":     {"CLOUD_CONFIG": "windows: 20m"},
		"broken pattern":  {"CLOUD_CONFIG": "{allow_principals: [{pattern: '(', reason: x}]}"},
		"unknown levels":  {"NOTIFY_FROM": "urgent"},
		"not a structure": {"CLOUD_CONFIG": "hello"},
	} {
		_, err := configure(environment(change), log)
		if err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), "wJalr") {
			t.Errorf("%s: the error holds the secret", name)
		}
	}
}
