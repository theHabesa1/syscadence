package sink

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
)

const (
	entraAuthority = "https://login.microsoftonline.com"
	monitorAPI     = "https://monitor.azure.com"
	// instanceMetadata is the same address on Azure, AWS and Google Cloud. The
	// Google name metadata.google.internal is not used, because a name can be
	// redirected by whoever controls the resolver.
	instanceMetadata = "http://169.254.169.254"
)

// entraToken gets tokens with a client secret.
// https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-client-creds-grant-flow
func entraToken(c *client, authority *url.URL, tenant, clientID string, clientSecret secret, audience string) *cache[secret] {
	const service = "Microsoft Entra"
	return newCache(c.now, func(ctx context.Context) (credential[secret], error) {
		form := url.Values{
			"grant_type":    {"client_credentials"},
			"client_id":     {clientID},
			"client_secret": {string(clientSecret)},
			"scope":         {audience + "/.default"},
		}
		res, err := c.do(ctx, call{
			service: service, auth: true, detail: entraDetail,
			build: func(ctx context.Context) (*http.Request, error) {
				return request(ctx, http.MethodPost, authority.JoinPath(tenant, "oauth2/v2.0/token"),
					"application/x-www-form-urlencoded", []byte(form.Encode()))
			},
		})
		if err != nil {
			return credential[secret]{}, err
		}
		return parseToken(service, res.body, c.now())
	})
}

var entraCode = regexp.MustCompile(`\bAADSTS[0-9]{4,8}\b`)

// entraDetail keeps only the error name and Microsoft's error number. The
// request held the client secret, so the free text is not shown.
func entraDetail(body []byte) string {
	var a struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(body, &a) != nil {
		return ""
	}
	out := safeName(a.Error)
	if code := entraCode.Find(body); code != nil {
		out += " " + string(code)
	}
	return out
}

var nameRE = regexp.MustCompile(`^[A-Za-z0-9_.\-]{1,80}$`)

// safeName passes short identifiers such as "invalid_client" and nothing else.
func safeName(s string) string {
	if nameRE.MatchString(s) {
		return s
	}
	return ""
}

// managedIdentityToken gets tokens from the Azure instance metadata service.
// clientID selects one of several user-assigned identities and may be empty.
// https://learn.microsoft.com/en-us/entra/identity/managed-identities-azure-resources/how-to-use-vm-token
func managedIdentityToken(c *client, metadata *url.URL, clientID, audience string) *cache[secret] {
	const service = "Azure managed identity"
	u := metadata.JoinPath("metadata/identity/oauth2/token")
	q := url.Values{"api-version": {"2018-02-01"}, "resource": {audience}}
	if clientID != "" {
		q.Set("client_id", clientID)
	}
	u.RawQuery = q.Encode()
	return newCache(c.now, func(ctx context.Context) (credential[secret], error) {
		res, err := c.do(ctx, call{
			service: service, auth: true, detail: entraDetail,
			build: func(ctx context.Context) (*http.Request, error) {
				req, err := request(ctx, http.MethodGet, u, "", nil)
				if err == nil {
					req.Header.Set("Metadata", "true")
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
