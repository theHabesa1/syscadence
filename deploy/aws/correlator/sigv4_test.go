package main

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

// The credentials, requests and signatures are the published examples of
// https://docs.aws.amazon.com/AmazonS3/latest/API/sig-v4-header-based-auth.html
// ("GET Bucket Lifecycle" and "Get Bucket (List Objects)"). The key pair is
// AWS's documentation example and opens nothing.
var exampleCredentials = credentials{
	accessKey: "AKIAIOSFODNN7EXAMPLE",
	secretKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
}

func TestSignMatchesPublishedExamples(t *testing.T) {
	now := time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC)
	for query, want := range map[string]string{
		"lifecycle":             "fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543",
		"max-keys=2&prefix=J":   "34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7",
		"prefix=J&max-keys=2":   "34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7",
		"prefix=%4a&max-keys=2": "34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7",
	} {
		req, err := http.NewRequest(http.MethodGet, "https://examplebucket.s3.amazonaws.com/?"+query, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-Amz-Content-Sha256", hexHash(nil))
		sign(req, nil, exampleCredentials, "us-east-1", "s3", now)
		got := req.Header.Get("Authorization")
		if !strings.HasSuffix(got, "Signature="+want) {
			t.Errorf("%s: %s", query, got)
		}
		if !strings.Contains(got, "Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date,") {
			t.Errorf("%s: header = %s", query, got)
		}
	}
}

func TestSignCoversTokenTargetAndBody(t *testing.T) {
	signature := func(change func(*http.Request, *credentials), body string) string {
		req, _ := http.NewRequest(http.MethodPost, "https://dynamodb.us-east-1.amazonaws.com/", nil)
		req.Header.Set("Content-Type", "application/x-amz-json-1.0")
		req.Header.Set("X-Amz-Target", "DynamoDB_20120810.Query")
		c := exampleCredentials
		change(req, &c)
		sign(req, []byte(body), c, "us-east-1", "dynamodb", time.Unix(1_700_000_000, 0))
		return req.Header.Get("Authorization")
	}
	same := func(*http.Request, *credentials) {}
	base := signature(same, "{}")
	if base != signature(same, "{}") {
		t.Fatal("signing is not deterministic")
	}
	if base == signature(same, "{ }") {
		t.Error("the body is not signed")
	}
	if base == signature(func(r *http.Request, _ *credentials) { r.Header.Set("X-Amz-Target", "DynamoDB_20120810.PutItem") }, "{}") {
		t.Error("the operation is not signed")
	}
	if with := signature(func(_ *http.Request, c *credentials) { c.sessionToken = "t" }, "{}"); !strings.Contains(with, "x-amz-security-token") {
		t.Errorf("the session token is not signed: %s", with)
	}
	if base != signature(func(r *http.Request, _ *credentials) { r.Header.Set("User-Agent", "x") }, "{}") {
		t.Error("headers that a proxy may change must not be signed")
	}
}

func TestCredentialsDoNotPrint(t *testing.T) {
	for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
		if out := fmt.Sprintf(format, exampleCredentials); strings.Contains(out, "wJalr") {
			t.Errorf("%s prints the secret", format)
		}
	}
}

func TestURIEncode(t *testing.T) {
	if got := uriEncode("a b/ä~*"); got != "a%20b%2F%C3%A4~%2A" {
		t.Error(got)
	}
}
