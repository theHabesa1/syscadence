package sink

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// awsKeys are AWS credentials. Only the access key ID may be printed.
type awsKeys struct {
	id      string
	secret  secret
	session secret // set for temporary credentials
}

// String keeps the keys out of formatted output. The fmt package does not use
// the methods of unexported fields.
func (k awsKeys) String() string { return k.id }

// GoString does the same for %#v.
func (k awsKeys) GoString() string { return k.id }

const (
	amzDate   = "20060102T150405Z"
	awsScheme = "AWS4-HMAC-SHA256"
)

// unsigned lists headers that proxies or net/http change on the way.
var unsigned = []string{"Authorization", "User-Agent", "Connection", "Accept-Encoding", "Expect", "Transfer-Encoding", "X-Amzn-Trace-Id"}

// signV4 signs req with AWS Signature Version 4. It covers the host and every
// header that is set at that moment. The path must consist of characters that
// need no escaping, which is true for every AWS address this package calls.
// https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv-create-signed-request.html
func signV4(req *http.Request, body []byte, keys awsKeys, region, service string, now time.Time) {
	stamp := now.UTC().Format(amzDate)
	req.Header.Set("X-Amz-Date", stamp)
	if keys.session != "" {
		req.Header.Set("X-Amz-Security-Token", string(keys.session))
	}
	headers, names := canonicalHeaders(req)
	path := req.URL.EscapedPath()
	if path == "" {
		path = "/"
	}
	payload := sha256.Sum256(body)
	canonical := strings.Join([]string{
		req.Method, path, canonicalQuery(req.URL.Query()), headers, names, hex.EncodeToString(payload[:]),
	}, "\n")

	scope := strings.Join([]string{stamp[:8], region, service, "aws4_request"}, "/")
	sum := sha256.Sum256([]byte(canonical))
	toSign := strings.Join([]string{awsScheme, stamp, scope, hex.EncodeToString(sum[:])}, "\n")

	signature := hex.EncodeToString(hmacSHA256(signingKey(keys.secret, stamp[:8], region, service), toSign))
	req.Header.Set("Authorization", awsScheme+" Credential="+keys.id+"/"+scope+
		", SignedHeaders="+names+", Signature="+signature)
}

// canonicalHeaders returns the header block, which ends with a newline, and the
// list of signed names.
func canonicalHeaders(req *http.Request) (block, names string) {
	host := req.Host
	if host == "" {
		host = req.URL.Host
	}
	values := map[string]string{"host": host}
	for name, vs := range req.Header {
		if slices.Contains(unsigned, http.CanonicalHeaderKey(name)) {
			continue
		}
		trimmed := make([]string, len(vs))
		for i, v := range vs {
			trimmed[i] = strings.Join(strings.Fields(v), " ")
		}
		values[strings.ToLower(name)] = strings.Join(trimmed, ",")
	}
	keys := make([]string, 0, len(values))
	for k := range values {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	var b strings.Builder
	for _, k := range keys {
		b.WriteString(k + ":" + values[k] + "\n")
	}
	return b.String(), strings.Join(keys, ";")
}

func canonicalQuery(q url.Values) string {
	var pairs []string
	for k, vs := range q {
		for _, v := range vs {
			pairs = append(pairs, awsEscape(k)+"="+awsEscape(v))
		}
	}
	slices.Sort(pairs)
	return strings.Join(pairs, "&")
}

// awsEscape encodes every byte except the unreserved characters. The functions
// in net/url turn a space into a plus sign.
func awsEscape(s string) string {
	const hexDigits = "0123456789ABCDEF"
	var b strings.Builder
	for i := range len(s) {
		c := s[i]
		if 'A' <= c && c <= 'Z' || 'a' <= c && c <= 'z' || '0' <= c && c <= '9' || strings.IndexByte("-._~", c) >= 0 {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(hexDigits[c>>4])
		b.WriteByte(hexDigits[c&15])
	}
	return b.String()
}

func signingKey(key secret, date, region, service string) []byte {
	k := hmacSHA256([]byte("AWS4"+string(key)), date)
	k = hmacSHA256(k, region)
	k = hmacSHA256(k, service)
	return hmacSHA256(k, "aws4_request")
}

func hmacSHA256(key []byte, data string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(data))
	return h.Sum(nil)
}
