package main

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"context"

	"github.com/theHabesa1/syscadence/internal/cloud"
	"github.com/theHabesa1/syscadence/internal/verdict"
)

// fakeAWS implements the few operations the function uses, with the conditional
// writes of DynamoDB.
type fakeAWS struct {
	t  *testing.T
	mu sync.Mutex

	items    map[string]item // pk + "\n" + sk
	page     int             // items per Query page
	findings []map[string]any
	messages []url.Values

	fail map[string]*apiError // answer for a service or an operation
	hits map[string]int
	// before runs inside a request, without the lock.
	before func(operation string)
}

func newFake(t *testing.T) (*fakeAWS, *httptest.Server) {
	f := &fakeAWS{t: t, items: map[string]item{}, page: 25, fail: map[string]*apiError{}, hits: map[string]int{}}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return f, srv
}

func (f *fakeAWS) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	service, path, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
	body, _ := io.ReadAll(r.Body)
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/") ||
		!strings.Contains(auth, "/us-east-1/"+service+"/aws4_request") || !strings.Contains(auth, "x-amz-security-token") {
		f.t.Errorf("%s: request is not signed as expected: %s", service, auth)
	}
	operation := service
	if target := r.Header.Get("X-Amz-Target"); target != "" {
		operation = strings.TrimPrefix(target, "DynamoDB_20120810.")
	}
	if f.before != nil {
		f.before(operation)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.hits[operation]++
	if e := f.fail[operation]; e != nil {
		w.WriteHeader(e.status)
		fmt.Fprintf(w, `{"__type":"com.amazonaws.x#%s","message":"text that must not be logged"}`, e.code)
		return
	}
	var out any = map[string]any{}
	switch {
	case operation == "PutItem":
		var in putInput
		f.decode(body, &in)
		if !f.put(in) {
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprint(w, `{"__type":"com.amazonaws.dynamodb.v20120810#ConditionalCheckFailedException","message":"no"}`)
			return
		}
	case operation == "Query":
		var in queryInput
		f.decode(body, &in)
		out = f.query(in)
	case service == "securityhub" && path == "findings/import":
		var in struct{ Findings []map[string]any }
		f.decode(body, &in)
		f.findings = append(f.findings, in.Findings...)
		out = map[string]any{"FailedCount": 0, "SuccessCount": len(in.Findings), "FailedFindings": []any{}}
	case service == "sns":
		form, err := url.ParseQuery(string(body))
		if err != nil {
			f.t.Errorf("sns: %v", err)
		}
		f.messages = append(f.messages, form)
	default:
		f.t.Errorf("unexpected call %s %s", service, path)
	}
	if err := json.NewEncoder(w).Encode(out); err != nil {
		f.t.Error(err)
	}
}

func (f *fakeAWS) decode(body []byte, into any) {
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		f.t.Errorf("request body: %v", err)
	}
}

func (f *fakeAWS) put(in putInput) bool {
	key := in.Item["pk"].S + "\n" + in.Item["sk"].S
	old, exists := f.items[key]
	switch in.ConditionExpression {
	case "":
	case "attribute_not_exists(pk)":
		if exists {
			return false
		}
	case "#v = :v":
		if !exists || in.ExpressionAttributeNames["#v"] != "version" || old["version"].N != in.ExpressionAttributeValues[":v"].N {
			return false
		}
	default:
		f.t.Errorf("unknown condition %q", in.ConditionExpression)
	}
	f.items[key] = in.Item
	return true
}

func (f *fakeAWS) query(in queryInput) queryOutput {
	if !in.ConsistentRead {
		f.t.Error("the read is not consistent")
	}
	v := in.ExpressionAttributeValues
	low, high := v[":a"].S, v[":b"].S
	if in.KeyConditionExpression == "pk = :p AND sk = :s" {
		low, high = v[":s"].S, v[":s"].S
	}
	var found []item
	for _, it := range f.items {
		if sk := it["sk"].S; it["pk"].S == v[":p"].S && sk >= low && sk <= high {
			found = append(found, it)
		}
	}
	slices.SortFunc(found, func(a, b item) int {
		c := strings.Compare(a["sk"].S, b["sk"].S)
		if !in.ScanIndexForward {
			c = -c
		}
		return c
	})
	if from := in.ExclusiveStartKey["sk"].S; from != "" {
		i := slices.IndexFunc(found, func(it item) bool { return it["sk"].S == from })
		found = found[i+1:]
	}
	n := f.page
	if in.Limit > 0 {
		n = min(n, in.Limit)
	}
	if len(found) <= n {
		return queryOutput{Items: found}
	}
	last := found[n-1]
	return queryOutput{Items: found[:n], LastEvaluatedKey: item{"pk": last["pk"], "sk": last["sk"]}}
}

func (f *fakeAWS) events() int {
	n := 0
	for k := range f.items {
		if strings.Contains(k, "\n"+eventPrefix) {
			n++
		}
	}
	return n
}

// newCorrelator returns a function that talks to the fake.
func newCorrelator(srv *httptest.Server, log io.Writer) *correlator {
	creds := exampleCredentials
	creds.sessionToken = "session-token-for-tests"
	client := newClient(creds, "us-east-1", "amazonaws.com")
	client.endpoint = func(service string) string { return srv.URL + "/" + service }
	client.pause = func(context.Context, time.Duration) error { return nil }
	cfg := cloud.DefaultConfig()
	return &correlator{
		cfg: cfg, filter: cloud.New(cfg), log: slog.New(slog.NewJSONHandler(log, nil)), now: time.Now,
		pause: func(context.Context, time.Duration) error { return nil },
		store: &store{client: client, table: "sessions", window: cfg.Window, limit: cfg.MaxEvents},
		deliver: &deliverer{
			client: client, account: "111122223333", partition: "aws", topic: "arn:aws:sns:us-east-1:111122223333:findings",
			securityHub: true, notifyFrom: verdict.Medium,
		},
	}
}
