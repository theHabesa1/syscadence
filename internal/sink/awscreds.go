package sink

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// awsSource finds AWS credentials in the order the AWS tools use: environment,
// container endpoint (ECS, EKS Pod Identity), instance metadata. Shared
// configuration files, single sign-on and web identity tokens are not
// supported.
type awsSource struct {
	client   *client // for metadata addresses
	metadata *url.URL
	ecs      *url.URL
	getenv   func(string) string
}

func newAWSSource(c *client) *awsSource {
	return &awsSource{
		client:   c,
		metadata: mustURL(instanceMetadata),
		ecs:      mustURL("http://169.254.170.2"),
		getenv:   os.Getenv,
	}
}

// mustURL is for constants only.
func mustURL(s string) *url.URL {
	u, err := url.Parse(s)
	if err != nil {
		panic(err)
	}
	return u
}

func (s *awsSource) cache(now func() time.Time) *cache[awsKeys] { return newCache(now, s.fetch) }

func (s *awsSource) fetch(ctx context.Context) (credential[awsKeys], error) {
	id, key := s.getenv("AWS_ACCESS_KEY_ID"), s.getenv("AWS_SECRET_ACCESS_KEY")
	switch {
	case id != "" && key != "":
		k := awsKeys{id: id, secret: secret(key), session: secret(s.getenv("AWS_SESSION_TOKEN"))}
		if !headerSafe(k.id) || !headerSafe(string(k.session)) {
			return credential[awsKeys]{}, errors.New("AWS credentials in the environment hold characters that are not allowed")
		}
		// Look again now and then: a wrapper may refresh the variables.
		return credential[awsKeys]{value: k, expires: s.client.now().Add(time.Hour)}, nil
	case id != "" || key != "":
		return credential[awsKeys]{}, errors.New("AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY must be set together")
	case s.getenv("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI") != "" || s.getenv("AWS_CONTAINER_CREDENTIALS_FULL_URI") != "":
		return s.container(ctx)
	}
	return s.instance(ctx)
}

// container asks the ECS or EKS endpoint.
// https://docs.aws.amazon.com/sdkref/latest/guide/feature-container-credentials.html
func (s *awsSource) container(ctx context.Context) (credential[awsKeys], error) {
	const service = "AWS container credentials"
	u, err := s.containerURL()
	if err != nil {
		return credential[awsKeys]{}, err
	}
	auth := s.getenv("AWS_CONTAINER_AUTHORIZATION_TOKEN")
	if path := s.getenv("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE"); path != "" {
		// EKS replaces the file regularly, so it is read every time.
		if auth, err = readToken(path); err != nil {
			return credential[awsKeys]{}, fmt.Errorf("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE: %w", err)
		}
	}
	if !headerSafe(auth) {
		return credential[awsKeys]{}, errors.New("the AWS container authorization token holds characters that are not allowed")
	}
	res, err := s.client.do(ctx, call{
		service: service, auth: true,
		build: func(ctx context.Context) (*http.Request, error) {
			req, err := request(ctx, http.MethodGet, u, "", nil)
			if err == nil && auth != "" {
				req.Header.Set("Authorization", auth)
			}
			return req, err
		},
	})
	if err != nil {
		return credential[awsKeys]{}, err
	}
	return parseAWSKeys(service, res.body, s.client.now())
}

func (s *awsSource) containerURL() (*url.URL, error) {
	if rel := s.getenv("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI"); rel != "" {
		ref, err := url.Parse(rel)
		if err != nil || !strings.HasPrefix(rel, "/") || ref.Host != "" {
			return nil, errors.New("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI must be a path that starts with a slash")
		}
		return s.ecs.ResolveReference(ref), nil
	}
	u, err := parseURL(s.getenv("AWS_CONTAINER_CREDENTIALS_FULL_URI"), credentialSource)
	if err != nil {
		return nil, fmt.Errorf("AWS_CONTAINER_CREDENTIALS_FULL_URI %w", err)
	}
	return u, nil
}

func readToken(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 64<<10))
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(data)), nil
}

// instance asks the instance metadata service, version 2 only. Version 1 needs
// no session token and can be reached through a confused proxy.
// https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instance-metadata-security-credentials.html
func (s *awsSource) instance(ctx context.Context) (credential[awsKeys], error) {
	const service = "AWS instance metadata"
	get := func(method, path, header, value string) (string, error) {
		res, err := s.client.do(ctx, call{
			service: service, auth: true,
			build: func(ctx context.Context) (*http.Request, error) {
				req, err := request(ctx, method, s.metadata.JoinPath(path), "", nil)
				if err == nil {
					req.Header.Set(header, value)
				}
				return req, err
			},
		})
		if err != nil {
			return "", err
		}
		return string(res.body), nil
	}
	const tokenHeader = "X-Aws-Ec2-Metadata-Token"
	token, err := get(http.MethodPut, "latest/api/token", tokenHeader+"-Ttl-Seconds", "300")
	if err != nil {
		return credential[awsKeys]{}, fmt.Errorf("no AWS credentials in the environment or from a container endpoint: %w", err)
	}
	token = strings.TrimSpace(token)
	if token == "" || !headerSafe(token) {
		return credential[awsKeys]{}, errors.New(service + ": the session token is not usable")
	}
	const base = "latest/meta-data/iam/security-credentials/"
	roles, err := get(http.MethodGet, base, tokenHeader, token)
	if err != nil {
		return credential[awsKeys]{}, fmt.Errorf("find the role of the instance: %w", err)
	}
	role, _, _ := strings.Cut(strings.TrimSpace(roles), "\n")
	if !validRole(role) {
		return credential[awsKeys]{}, errors.New(service + ": no role is attached to the instance")
	}
	keys, err := get(http.MethodGet, base+role, tokenHeader, token)
	if err != nil {
		return credential[awsKeys]{}, err
	}
	return parseAWSKeys(service, []byte(keys), s.client.now())
}

// validRole checks the characters AWS allows in a role name.
func validRole(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	return strings.Trim(s, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+=,.@_-") == "" && s != "." && s != ".."
}

// parseAWSKeys reads the answer of either endpoint. Its errors do not repeat it.
func parseAWSKeys(service string, body []byte, now time.Time) (credential[awsKeys], error) {
	var a struct {
		AccessKeyID     string `json:"AccessKeyId"`
		SecretAccessKey string
		Token           string
		Expiration      time.Time
	}
	if err := json.Unmarshal(body, &a); err != nil || a.AccessKeyID == "" || a.SecretAccessKey == "" ||
		!headerSafe(a.AccessKeyID) || !headerSafe(a.Token) {
		return credential[awsKeys]{}, fmt.Errorf("%s: the answer holds no usable credentials", service)
	}
	if a.Expiration.IsZero() {
		a.Expiration = now.Add(15 * time.Minute)
	}
	return credential[awsKeys]{
		value:   awsKeys{id: a.AccessKeyID, secret: secret(a.SecretAccessKey), session: secret(a.Token)},
		expires: a.Expiration,
	}, nil
}
