package sink

import (
	"context"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/theHabesa1/syscadence/internal/verdict"
)

const (
	testUUID = "11111111-2222-3333-4444-555555555555"
	testDCR  = "dcr-0123456789abcdef0123456789abcdef"
)

func testEnvironment(t *testing.T, vars map[string]string) environment {
	c, _ := testClient(t)
	return environment{
		getenv: func(k string) string { return vars[k] }, client: c,
		metadata: func(...int) *client { return c },
	}
}

func TestConfigErrors(t *testing.T) {
	const leak = "https://example.com/LEAK"
	env := testEnvironment(t, map[string]string{"HOOK": leak, "PLAIN": "http://example.com/LEAK", "CTRL": "LEAK\x00"})
	for name, tc := range map[string]struct {
		c    Config
		want string
	}{
		"no type":            {Config{}, "type is missing"},
		"unknown type":       {Config{Type: "splunk"}, "securityhub"},
		"field of another":   {Config{Type: "jsonl", URL: leak}, "url has no meaning for type jsonl"},
		"severity":           {Config{Type: "jsonl", MinSeverity: "hgih"}, "min_severity"},
		"batch size":         {Config{Type: "jsonl", BatchSize: 5000}, "batch_size"},
		"spill size alone":   {Config{Type: "jsonl", MaxSpillMB: 5}, "spill_file"},
		"negative interval":  {Config{Type: "jsonl", FlushInterval: -time.Second}, "flush_interval"},
		"name":               {Config{Type: "jsonl", Name: "a b"}, "name"},
		"file":               {Config{Type: "jsonl", File: filepath.Join(t.TempDir(), "no", "such", "dir")}, "file"},
		"no url":             {Config{Type: "rapid7"}, "url_env is missing"},
		"two urls":           {Config{Type: "rapid7", URL: leak, URLEnv: "HOOK"}, "not both"},
		"value as name":      {Config{Type: "rapid7", URLEnv: leak}, "name of an environment variable"},
		"unset variable":     {Config{Type: "rapid7", URLEnv: "NOPE"}, "NOPE is not set"},
		"control characters": {Config{Type: "rapid7", URLEnv: "CTRL"}, "not allowed"},
		"plain http":         {Config{Type: "rapid7", URLEnv: "PLAIN"}, "must use https"},
		"unset token":        {Config{Type: "webhook", URLEnv: "HOOK", TokenEnv: "NOPE"}, "token_env"},
		"no endpoint":        {Config{Type: "sentinel"}, "endpoint is missing"},
		"resource id":        {Config{Type: "sentinel", Endpoint: "https://example.com", DCRImmutableID: "/subscriptions/x"}, "immutableId"},
		"stream":             {Config{Type: "sentinel", Endpoint: "https://example.com", DCRImmutableID: testDCR, Stream: "X"}, "Custom-"},
		"no identity":        {Config{Type: "sentinel", Endpoint: "https://example.com", DCRImmutableID: testDCR}, "managed_identity"},
		"both identities":    {Config{Type: "sentinel", Endpoint: "https://example.com", DCRImmutableID: testDCR, ManagedIdentity: true, TenantID: "t"}, "does not go together"},
		"location":           {Config{Type: "secops", Project: "my-project", Location: "eu/../x", Instance: testUUID}, "location"},
		"instance":           {Config{Type: "secops", Project: "my-project", Location: "eu", Instance: "x"}, "customer ID"},
		"project":            {Config{Type: "gcplogging", Project: "a/b"}, "project"},
		"key file":           {Config{Type: "gcplogging", Project: "my-project", CredentialsFile: filepath.Join(t.TempDir(), "none")}, "credentials_file"},
		"region":             {Config{Type: "securityhub", Region: "example.com/", Account: "111122223333"}, "region"},
		"account":            {Config{Type: "securityhub", Region: "eu-west-1", Account: "1"}, "12-digit"},
	} {
		_, err := fromConfig(tc.c, env)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want something about %q", name, err, tc.want)
			continue
		}
		mustNotContain(t, err, "LEAK")
	}
}

func TestConfigBuildsEveryType(t *testing.T) {
	srv := newServer(t, func(_ int, r received, w http.ResponseWriter) {
		if strings.Contains(r.path, "token") {
			_, _ = w.Write([]byte(`{"access_token":"tok","expires_in":3600}`))
		} else {
			_, _ = w.Write([]byte(`{"FailedCount":0}`))
		}
	})
	keyFile, _ := writeKeyFile(t, srv.URL+"/token")
	env := testEnvironment(t, map[string]string{
		"HOOK": srv.URL + "/hook", "SECRET": "s", "AWS_ACCESS_KEY_ID": "AKIAIOSFODNN7EXAMPLE", "AWS_SECRET_ACCESS_KEY": "k",
	})
	for _, tc := range []struct {
		text, path string
	}{
		{"{type: rapid7, url_env: HOOK}", "/hook"},
		{"{type: webhook, url: " + srv.URL + "/hook, token_env: SECRET}", "/hook"},
		{"{type: sentinel, endpoint: " + srv.URL + ", dcr_immutable_id: " + testDCR + ", tenant_id: " + testUUID + ", client_id: " + testUUID + ", client_secret_env: SECRET, authority_url: " + srv.URL + "}",
			"/dataCollectionRules/" + testDCR + "/streams/Custom-SyscadenceVerdicts"},
		{"{type: secops, endpoint: " + srv.URL + ", project: my-project, location: us, instance: " + testUUID + ", credentials_file: '" + filepath.ToSlash(keyFile) + "'}",
			"/v1/projects/my-project/locations/us/instances/" + testUUID + "/events:import"},
		{"{type: gcplogging, endpoint: " + srv.URL + ", project: my-project, credentials_file: '" + filepath.ToSlash(keyFile) + "'}", "/v2/entries:write"},
		{"{type: securityhub, endpoint: " + srv.URL + ", region: eu-west-1, account: 012345678901, name: hub}", "/findings/import"},
	} {
		var c Config
		if err := yaml.Unmarshal([]byte(tc.text), &c); err != nil {
			t.Fatal(err)
		}
		s, err := fromConfig(c, env)
		if err != nil {
			t.Errorf("%s: %v", c.Type, err)
			continue
		}
		if s.Name() != c.label() {
			t.Errorf("name %q", s.Name())
		}
		if err := s.Send(context.Background(), verdicts(1)); err != nil {
			t.Errorf("%s: %v", c.Type, err)
		}
		reqs := srv.requests()
		if last := reqs[len(reqs)-1]; last.path != tc.path {
			t.Errorf("%s: path %s, want %s", c.Type, last.path, tc.path)
		}
	}
}

func TestQueueOptionsFromConfig(t *testing.T) {
	for typ, want := range map[string]verdict.Severity{
		"jsonl": verdict.Informational, "ocsf": verdict.Informational, "rapid7": verdict.Medium, "webhook": verdict.Medium,
		"sentinel": verdict.Medium, "secops": verdict.Medium, "gcplogging": verdict.Medium, "securityhub": verdict.Medium,
	} {
		if got := (Config{Type: typ}).QueueOptions().MinSeverity; got != want {
			t.Errorf("%s: %s, want %s", typ, got, want)
		}
	}
	var c Config
	if err := yaml.Unmarshal([]byte("{type: rapid7, min_severity: high, spill_file: s, max_spill_mb: 2, max_pending: 50, batch_size: 7, flush_interval: 10s}"), &c); err != nil {
		t.Fatal(err)
	}
	o := c.QueueOptions()
	if o.MinSeverity != verdict.High || o.SpillFile != "s" || o.MaxSpillBytes != 2<<20 || o.MaxPending != 50 || o.BatchSize != 7 || o.FlushInterval != 10*time.Second {
		t.Errorf("%+v", o)
	}
}

func TestCheckConfigs(t *testing.T) {
	ok := []Config{{Type: "jsonl", File: "a", SpillFile: "s1"}, {Type: "rapid7", URLEnv: "X", SpillFile: "s2"}, {Type: "jsonl", Name: "second", File: "b"}}
	if err := CheckConfigs(ok); err != nil {
		t.Error(err)
	}
	for want, cs := range map[string][]Config{
		"used twice":      {{Type: "jsonl"}, {Type: "jsonl"}},
		"same spill_file": {{Type: "jsonl", SpillFile: "s"}, {Type: "ocsf", SpillFile: "./s"}},
		"same file":       {{Type: "jsonl", File: "f"}, {Type: "ocsf", File: "x/../f"}},
		"output file":     {{Type: "jsonl", File: "f"}, {Type: "ocsf", SpillFile: "f"}},
		"sinks[1]":        {{Type: "jsonl"}, {Type: "nope"}},
	} {
		if err := CheckConfigs(cs); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", want, err)
		}
	}
}

// Every field must belong to at least one type, or it could never be set.
func TestEveryFieldIsUsed(t *testing.T) {
	var all []string
	for _, st := range sinkTypes {
		all = append(all, st.fields...)
	}
	c := Config{
		File: "x", URL: "x", URLEnv: "x", TokenEnv: "x", Endpoint: "x", DCRImmutableID: "x", Stream: "x", TenantID: "x", ClientID: "x",
		ClientSecretEnv: "x", ManagedIdentity: true, AuthorityURL: "x", Audience: "x", Project: "x", Location: "x", Instance: "x",
		CredentialsFile: "x", Region: "x", Account: "x",
	}
	if err := c.unusedFields(slices.Compact(slices.Sorted(slices.Values(all)))); err != nil {
		t.Error(err)
	}
}
