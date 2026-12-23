package sink

import (
	"encoding/hex"
	"net/http"
	"strings"
	"testing"
	"time"
)

// AWS publishes these example credentials and results. They are not accounts.
// Suite: https://github.com/awslabs/aws-c-auth/tree/main/tests/aws-signing-test-suite/v4
// S3: https://docs.aws.amazon.com/AmazonS3/latest/API/sig-v4-header-based-auth.html
var (
	suiteKeys = awsKeys{id: "AKIDEXAMPLE", secret: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"}
	docsKeys  = awsKeys{id: "AKIAIOSFODNN7EXAMPLE", secret: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}
	suiteTime = time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC)
)

func TestSigV4PublishedValues(t *testing.T) {
	for _, tc := range []struct {
		name, method, url, body string
		header                  map[string]string
		keys                    awsKeys
		service                 string
		at                      time.Time
		signature               string
	}{
		{
			name: "post-vanilla", method: "POST", url: "https://example.amazonaws.com/",
			keys: suiteKeys, service: "service", at: suiteTime,
			signature: "5da7c1a2acd57cee7505fc6676e4e544621c30862966e37dddb68e92efbe5d6b",
		},
		{
			name: "post-x-www-form-urlencoded", method: "POST", url: "https://example.amazonaws.com/", body: "Param1=value1",
			header: map[string]string{
				"Content-Type": "application/x-www-form-urlencoded", "Content-Length": "13",
				"X-Amz-Content-Sha256": "9095672bbd1f56dfc5b65f3e153adc8731a4a654192329106275f4c7b24d0b6e",
			},
			keys: suiteKeys, service: "service", at: suiteTime,
			signature: "d3875051da38690788ef43de4db0d8f280229d82040bfac253562e56c3f20e0b",
		},
		{
			name: "S3 GET Object", method: "GET", url: "https://examplebucket.s3.amazonaws.com/test.txt",
			header: map[string]string{
				"Range":                "bytes=0-9",
				"X-Amz-Content-Sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
			},
			keys: docsKeys, service: "s3", at: time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC),
			signature: "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41",
		},
		{
			name: "S3 GET Bucket, query", method: "GET", url: "https://examplebucket.s3.amazonaws.com/?prefix=J&max-keys=2",
			header: map[string]string{"X-Amz-Content-Sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
			keys:   docsKeys, service: "s3", at: time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC),
			signature: "34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7",
		},
	} {
		req, err := http.NewRequest(tc.method, tc.url, strings.NewReader(tc.body))
		if err != nil {
			t.Fatal(err)
		}
		for k, v := range tc.header {
			req.Header.Set(k, v)
		}
		signV4(req, []byte(tc.body), tc.keys, "us-east-1", tc.service, tc.at)
		auth := req.Header.Get("Authorization")
		if !strings.HasSuffix(auth, "Signature="+tc.signature) {
			t.Errorf("%s: %s\nwant signature %s", tc.name, auth, tc.signature)
		}
		if strings.Contains(auth, string(tc.keys.secret)) {
			t.Errorf("%s: the header shows the secret key", tc.name)
		}
	}
}

// The derivation example of the IAM user guide.
func TestSigningKey(t *testing.T) {
	got := hex.EncodeToString(signingKey(suiteKeys.secret, "20150830", "us-east-1", "iam"))
	if want := "c4afb1cc5771d871763a393e44b703571b55cc28424d1a5e86da6ed3c154a4b9"; got != want {
		t.Errorf("%s, want %s", got, want)
	}
}

func TestSigV4CoversTheSessionToken(t *testing.T) {
	req, err := http.NewRequest(http.MethodPost, "https://securityhub.us-east-1.amazonaws.com/findings/import", nil)
	if err != nil {
		t.Fatal(err)
	}
	keys := docsKeys
	keys.session = "session-token"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "syscadence") // changed by proxies, so not signed
	signV4(req, nil, keys, "us-east-1", "securityhub", suiteTime)
	if req.Header.Get("X-Amz-Security-Token") != "session-token" {
		t.Error("the session token is not sent")
	}
	if auth := req.Header.Get("Authorization"); !strings.Contains(auth, "SignedHeaders=content-type;host;x-amz-date;x-amz-security-token,") {
		t.Errorf("signed headers: %s", auth)
	}
}

func TestAWSEscape(t *testing.T) {
	if got := awsEscape("a b/c~d+é*"); got != "a%20b%2Fc~d%2B%C3%A9%2A" {
		t.Error(got)
	}
}
