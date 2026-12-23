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
	"io"
	"net/http"
	"net/url"
	"os"
	"time"
)

const (
	googleTokenURL = "https://oauth2.googleapis.com/token"
	scopeLogging   = "https://www.googleapis.com/auth/logging.write"
	scopeChronicle = "https://www.googleapis.com/auth/chronicle"
)

// serviceAccount is the part of a Google key file that we use.
type serviceAccount struct {
	email    string
	keyID    string
	key      *rsa.PrivateKey
	tokenURL *url.URL
}

// loadServiceAccount reads a key file. Its errors never repeat the content.
func loadServiceAccount(path string) (*serviceAccount, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 64<<10))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	sa, err := parseServiceAccount(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return sa, nil
}

func parseServiceAccount(data []byte) (*serviceAccount, error) {
	var f struct {
		Type       string `json:"type"`
		Email      string `json:"client_email"`
		KeyID      string `json:"private_key_id"`
		PrivateKey string `json:"private_key"`
		TokenURL   string `json:"token_uri"`
	}
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, errors.New("is not a JSON key file")
	}
	if f.Type != "service_account" {
		return nil, errors.New(`must be a key file with "type": "service_account"; other credential types are not supported`)
	}
	if f.Email == "" {
		return nil, errors.New("has no client_email")
	}
	if f.TokenURL == "" {
		f.TokenURL = googleTokenURL
	}
	u, err := parseURL(f.TokenURL, receiver)
	if err != nil {
		return nil, fmt.Errorf("token_uri %w", err)
	}
	key, err := parseRSAKey([]byte(f.PrivateKey))
	if err != nil {
		return nil, err
	}
	return &serviceAccount{email: f.Email, keyID: f.KeyID, key: key, tokenURL: u}, nil
}

func parseRSAKey(data []byte) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("private_key is not in PEM form")
	}
	if parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		if key, ok := parsed.(*rsa.PrivateKey); ok {
			return key, nil
		}
		return nil, errors.New("private_key is not an RSA key")
	}
	key, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil {
		return nil, errors.New("private_key cannot be read")
	}
	return key, nil
}

// assertion builds the signed JWT that is exchanged for an access token.
// https://developers.google.com/identity/protocols/oauth2/service-account
func (sa *serviceAccount) assertion(scope string, now time.Time) (string, error) {
	header, err := json.Marshal(struct {
		Alg string `json:"alg"`
		Typ string `json:"typ"`
		Kid string `json:"kid,omitempty"`
	}{"RS256", "JWT", sa.keyID})
	if err != nil {
		return "", err
	}
	claims, err := json.Marshal(map[string]any{
		"iss": sa.email, "scope": scope, "aud": sa.tokenURL.String(),
		"iat": now.Unix(), "exp": now.Add(time.Hour).Unix(),
	})
	if err != nil {
		return "", err
	}
	b64 := base64.RawURLEncoding
	signed := b64.EncodeToString(header) + "." + b64.EncodeToString(claims)
	sum := sha256.Sum256([]byte(signed))
	sig, err := rsa.SignPKCS1v15(rand.Reader, sa.key, crypto.SHA256, sum[:])
	if err != nil {
		return "", errors.New("sign the token request: the private key was refused")
	}
	return signed + "." + b64.EncodeToString(sig), nil
}

// serviceAccountToken exchanges signed assertions for access tokens.
func serviceAccountToken(c *client, sa *serviceAccount, scope string) *cache[secret] {
	const service = "Google OAuth"
	return newCache(c.now, func(ctx context.Context) (credential[secret], error) {
		res, err := c.do(ctx, call{
			service: service, auth: true, detail: oauthDetail,
			build: func(ctx context.Context) (*http.Request, error) {
				jwt, err := sa.assertion(scope, c.now())
				if err != nil {
					return nil, err
				}
				form := url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"}, "assertion": {jwt}}
				return request(ctx, http.MethodPost, sa.tokenURL, "application/x-www-form-urlencoded", []byte(form.Encode()))
			},
		})
		if err != nil {
			return credential[secret]{}, err
		}
		return parseToken(service, res.body, c.now())
	})
}

// googleMetadataToken gets the token of the service account attached to the
// machine. The scopes are those given to the instance.
// https://docs.cloud.google.com/compute/docs/access/authenticate-workloads
func googleMetadataToken(c *client, metadata *url.URL) *cache[secret] {
	const service = "Google metadata server"
	u := metadata.JoinPath("computeMetadata/v1/instance/service-accounts/default/token")
	return newCache(c.now, func(ctx context.Context) (credential[secret], error) {
		res, err := c.do(ctx, call{
			service: service, auth: true, detail: oauthDetail,
			build: func(ctx context.Context) (*http.Request, error) {
				req, err := request(ctx, http.MethodGet, u, "", nil)
				if err == nil {
					req.Header.Set("Metadata-Flavor", "Google")
				}
				return req, err
			},
		})
		if err != nil {
			return credential[secret]{}, err
		}
		return parseToken(service, res.body, c.now())
	})
}

// oauthDetail keeps the error name only: the request held an assertion.
func oauthDetail(body []byte) string {
	var a struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(body, &a) != nil {
		return ""
	}
	return safeName(a.Error)
}

// googleError is the error body of Google APIs.
type googleError struct {
	Error struct {
		Status  string `json:"status"`
		Message string `json:"message"`
		Details []struct {
			Type string `json:"@type"`
			// Entries is set for WriteLogEntriesPartialErrors, keyed by position.
			Entries map[string]struct {
				Code    int    `json:"code"`
				Message string `json:"message"`
			} `json:"logEntryErrors"`
		} `json:"details"`
	} `json:"error"`
}

func googleDetail(body []byte) string {
	var g googleError
	if json.Unmarshal(body, &g) != nil || g.Error.Message == "" {
		return excerpt(body)
	}
	return excerpt([]byte(g.Error.Status + " " + g.Error.Message))
}
