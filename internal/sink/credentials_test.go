package sink

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCacheRenewsShortlyBeforeExpiry(t *testing.T) {
	now, fetched := testTime, 0
	c := newCache(func() time.Time { return now }, func(context.Context) (credential[int], error) {
		fetched++
		return credential[int]{value: fetched, expires: now.Add(time.Hour)}, nil
	})
	for _, step := range []struct {
		after time.Duration
		want  int
	}{{0, 1}, {56 * time.Minute, 1}, {58 * time.Minute, 2}} {
		now = testTime.Add(step.after)
		if got, err := c.get(t.Context()); err != nil || got != step.want {
			t.Errorf("after %v: %d %v, want %d", step.after, got, err, step.want)
		}
	}
	c.drop()
	if got, _ := c.get(t.Context()); got != 3 {
		t.Errorf("after drop: %d", got)
	}
}

func TestCacheDoesNotKeepExpiredCredentials(t *testing.T) {
	fetched := 0
	c := newCache(func() time.Time { return testTime }, func(context.Context) (credential[int], error) {
		fetched++
		return credential[int]{value: fetched, expires: testTime.Add(-time.Hour)}, nil
	})
	_, _ = c.get(t.Context())
	if got, _ := c.get(t.Context()); got != 2 {
		t.Errorf("an expired credential was used again")
	}
}

func TestEntraToken(t *testing.T) {
	const clientSecret = "entra-secret-value"
	srv := newServer(t, func(n int, _ received, w http.ResponseWriter) {
		if n > 1 {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = fmt.Fprintf(w, `{"error":"invalid_client","error_description":"AADSTS7000215: wrong secret %s"}`, clientSecret)
			return
		}
		_, _ = w.Write([]byte(`{"token_type":"Bearer","expires_in":3599,"access_token":"tok"}`))
	})
	c, _ := testClient(t)
	tokens := entraToken(c, srv.address(t), "tenant.example.com", "11111111-2222-3333-4444-555555555555", clientSecret, monitorAPI)
	for range 2 { // the second one comes from the cache
		if got, err := tokens.get(t.Context()); err != nil || string(got) != "tok" {
			t.Fatalf("%v", err)
		}
	}
	if len(srv.requests()) != 1 {
		t.Fatalf("%d token requests", len(srv.requests()))
	}
	r := srv.requests()[0]
	form, err := url.ParseQuery(string(r.body))
	if err != nil {
		t.Fatal(err)
	}
	if r.path != "/tenant.example.com/oauth2/v2.0/token" || form.Get("scope") != "https://monitor.azure.com/.default" || form.Get("grant_type") != "client_credentials" || form.Get("client_secret") != clientSecret {
		t.Errorf("%s %v", r.path, form)
	}
	tokens.drop()
	_, err = tokens.get(t.Context())
	mustNotContain(t, err, clientSecret)
	if errors.Is(err, ErrRejected) || !strings.Contains(err.Error(), "invalid_client AADSTS7000215") {
		t.Errorf("got %v", err)
	}
}

// A refused credential must never look like a refused verdict.
func TestTokenFailureIsNotARejection(t *testing.T) {
	srv := newServer(t, status(http.StatusBadRequest))
	c, _ := testClient(t)
	tokens := entraToken(c, srv.address(t), "t", "c", "s", monitorAPI)
	s := newSentinel("sentinel", c, srv.address(t), "dcr-00000000", SentinelStream, tokens)
	if err := s.Send(t.Context(), verdicts(2)); err == nil || errors.Is(err, ErrRejected) {
		t.Errorf("got %v", err)
	}
}

func TestManagedIdentity(t *testing.T) {
	srv := newServer(t, func(n int, _ received, w http.ResponseWriter) {
		if n == 1 {
			w.WriteHeader(http.StatusGone) // the service is being updated
			return
		}
		// A token that was issued earlier: expires_in is the full lifetime.
		_, _ = fmt.Fprintf(w, `{"access_token":"tok","expires_in":"86399","expires_on":"%d"}`, testTime.Add(10*time.Minute).Unix())
	})
	c, _ := testClient(t)
	c.retry.also = []int{404, 410}
	tokens := managedIdentityToken(c, srv.address(t), "11111111-2222-3333-4444-555555555555", monitorAPI)
	if got, err := tokens.get(t.Context()); err != nil || string(got) != "tok" {
		t.Fatal(err)
	}
	r := srv.requests()[1]
	q, err := url.ParseQuery(r.query)
	if err != nil {
		t.Fatal(err)
	}
	if r.header.Get("Metadata") != "true" || r.path != "/metadata/identity/oauth2/token" || q.Get("resource") != monitorAPI || q.Get("api-version") != "2018-02-01" || q.Get("client_id") == "" {
		t.Errorf("%+v", r)
	}
	if !tokens.cur.expires.Equal(testTime.Add(10 * time.Minute)) {
		t.Errorf("expires %v: expires_on must win", tokens.cur.expires)
	}
}

func TestParseTokenRefusesNonsense(t *testing.T) {
	for _, body := range []string{``, `{}`, `[]`, `{"access_token":""}`, `{"access_token":"a\r\nX: y"}`, `{"access_token":"leaky-token","expires_in":"soon"}`} {
		if _, err := parseToken("x", []byte(body), testTime); err == nil || strings.Contains(err.Error(), "leaky") {
			t.Errorf("%s: %v", body, err)
		}
	}
}

// writeKeyFile makes a service-account file with a key that exists only in this
// test.
func writeKeyFile(t *testing.T, tokenURL string) (string, *rsa.PrivateKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(map[string]string{
		"type": "service_account", "client_email": "sensor@my-project.iam.gserviceaccount.com", "private_key_id": "kid1",
		"private_key": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), "token_uri": tokenURL,
	})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "key.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path, key
}

func TestServiceAccountToken(t *testing.T) {
	srv := newServer(t, func(_ int, _ received, w http.ResponseWriter) {
		_, _ = w.Write([]byte(`{"access_token":"tok","expires_in":3600,"token_type":"Bearer"}`))
	})
	path, key := writeKeyFile(t, srv.URL+"/token")
	sa, err := loadServiceAccount(path)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := testClient(t)
	if got, err := serviceAccountToken(c, sa, scopeLogging).get(t.Context()); err != nil || string(got) != "tok" {
		t.Fatal(err)
	}
	form, err := url.ParseQuery(string(srv.requests()[0].body))
	if err != nil {
		t.Fatal(err)
	}
	if form.Get("grant_type") != "urn:ietf:params:oauth:grant-type:jwt-bearer" {
		t.Errorf("grant type %q", form.Get("grant_type"))
	}
	parts := strings.Split(form.Get("assertion"), ".")
	if len(parts) != 3 {
		t.Fatalf("%d parts", len(parts))
	}
	decode := func(s string) []byte {
		b, err := base64.RawURLEncoding.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, sum[:], decode(parts[2])); err != nil {
		t.Errorf("signature: %v", err)
	}
	var header, claims map[string]any
	if err := errors.Join(json.Unmarshal(decode(parts[0]), &header), json.Unmarshal(decode(parts[1]), &claims)); err != nil {
		t.Fatal(err)
	}
	if header["alg"] != "RS256" || header["kid"] != "kid1" || claims["aud"] != srv.URL+"/token" || claims["scope"] != scopeLogging ||
		claims["iss"] != "sensor@my-project.iam.gserviceaccount.com" || claims["exp"].(float64)-claims["iat"].(float64) != 3600 {
		t.Errorf("%v %v", header, claims)
	}
}

func TestServiceAccountFileErrors(t *testing.T) {
	for name, content := range map[string]string{
		"not json": "KEEPSECRET", "wrong type": `{"type":"authorized_user","refresh_token":"KEEPSECRET"}`,
		"no key":   `{"type":"service_account","client_email":"a","private_key":"KEEPSECRET"}`,
		"bad key":  `{"type":"service_account","client_email":"a","private_key":"-----BEGIN PRIVATE KEY-----\nS0VFUFNFQ1JFVA==\n-----END PRIVATE KEY-----"}`,
		"http url": `{"type":"service_account","client_email":"a","private_key":"KEEPSECRET","token_uri":"http://example.com/"}`,
	} {
		_, err := parseServiceAccount([]byte(content))
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		mustNotContain(t, err, "KEEPSECRET", "S0VFUFNFQ1JFVA")
	}
}

func TestGoogleMetadataToken(t *testing.T) {
	srv := newServer(t, func(_ int, _ received, w http.ResponseWriter) {
		_, _ = w.Write([]byte(`{"access_token":"tok","expires_in":3599,"token_type":"Bearer"}`))
	})
	c, _ := testClient(t)
	if got, err := googleMetadataToken(c, srv.address(t)).get(t.Context()); err != nil || string(got) != "tok" {
		t.Fatal(err)
	}
	if r := srv.requests()[0]; r.header.Get("Metadata-Flavor") != "Google" || r.path != "/computeMetadata/v1/instance/service-accounts/default/token" {
		t.Errorf("%+v", r)
	}
}

func awsTestSource(t *testing.T, srv *fakeServer, env map[string]string) *awsSource {
	c, _ := testClient(t)
	s := newAWSSource(c)
	s.getenv = func(k string) string { return env[k] }
	if srv != nil {
		s.metadata, s.ecs = srv.address(t), srv.address(t)
	}
	return s
}

const awsAnswer = `{"Code":"Success","AccessKeyId":"ASIAIOSFODNN7EXAMPLE","SecretAccessKey":"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY","Token":"session","Expiration":"2026-12-23T16:00:00Z"}`

func TestAWSCredentialsFromEnvironment(t *testing.T) {
	s := awsTestSource(t, nil, map[string]string{"AWS_ACCESS_KEY_ID": "AKIAIOSFODNN7EXAMPLE", "AWS_SECRET_ACCESS_KEY": "k", "AWS_SESSION_TOKEN": "s"})
	got, err := s.fetch(t.Context())
	if err != nil || got.value.id != "AKIAIOSFODNN7EXAMPLE" || got.value.secret != "k" || got.value.session != "s" {
		t.Errorf("%v %v", got.value.id, err)
	}
	s = awsTestSource(t, nil, map[string]string{"AWS_ACCESS_KEY_ID": "AKIAIOSFODNN7EXAMPLE"})
	if _, err := s.fetch(t.Context()); err == nil {
		t.Error("half a credential was accepted")
	}
}

func TestAWSCredentialsFromInstance(t *testing.T) {
	srv := newServer(t, func(_ int, r received, w http.ResponseWriter) {
		switch {
		case r.method == http.MethodPut && r.path == "/latest/api/token" && r.header.Get("X-Aws-Ec2-Metadata-Token-Ttl-Seconds") != "":
			_, _ = w.Write([]byte("imds-token"))
		case r.header.Get("X-Aws-Ec2-Metadata-Token") != "imds-token":
			w.WriteHeader(http.StatusUnauthorized)
		case r.path == "/latest/meta-data/iam/security-credentials/":
			_, _ = w.Write([]byte("sensor-role\n"))
		case r.path == "/latest/meta-data/iam/security-credentials/sensor-role":
			_, _ = w.Write([]byte(awsAnswer))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	got, err := awsTestSource(t, srv, nil).fetch(t.Context())
	if err != nil || got.value.id != "ASIAIOSFODNN7EXAMPLE" || got.value.session != "session" || got.expires.Hour() != 16 {
		t.Errorf("%v %v", got.value.id, err)
	}
}

func TestAWSRoleNameCannotLeaveItsPath(t *testing.T) {
	for _, role := range []string{"", "..", "a/b", "a b", "<html>", strings.Repeat("r", 65)} {
		if validRole(role) {
			t.Errorf("%q accepted", role)
		}
	}
}

func TestAWSCredentialsFromContainer(t *testing.T) {
	file := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(file, []byte("pod-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	srv := newServer(t, func(_ int, r received, w http.ResponseWriter) {
		if r.path == "/v2/credentials" && r.query == "a=1" && r.header.Get("Authorization") == "" ||
			r.path == "/v1/credentials" && r.header.Get("Authorization") == "pod-token" {
			_, _ = w.Write([]byte(awsAnswer))
			return
		}
		w.WriteHeader(http.StatusForbidden)
	})
	for name, env := range map[string]map[string]string{
		"ecs": {"AWS_CONTAINER_CREDENTIALS_RELATIVE_URI": "/v2/credentials?a=1"},
		"eks": {"AWS_CONTAINER_CREDENTIALS_FULL_URI": srv.URL + "/v1/credentials", "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE": file},
	} {
		if got, err := awsTestSource(t, srv, env).fetch(t.Context()); err != nil || got.value.id != "ASIAIOSFODNN7EXAMPLE" {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, env := range []map[string]string{
		{"AWS_CONTAINER_CREDENTIALS_FULL_URI": "http://example.com/credentials"},
		{"AWS_CONTAINER_CREDENTIALS_RELATIVE_URI": "//example.com/credentials"},
		{"AWS_CONTAINER_CREDENTIALS_RELATIVE_URI": "@example.com/credentials"},
	} {
		if _, err := awsTestSource(t, srv, env).containerURL(); err == nil {
			t.Errorf("%v: the token would go to another host", env)
		}
	}
}
