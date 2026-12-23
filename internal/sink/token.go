package sink

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// credential is a short-lived secret with its expiry.
type credential[T any] struct {
	value   T
	expires time.Time
}

// cache keeps a credential until shortly before it expires.
type cache[T any] struct {
	fetch func(context.Context) (credential[T], error)
	now   func() time.Time

	mu    sync.Mutex
	have  bool
	cur   credential[T]
	renew time.Time
}

// renewBefore is how long before expiry a credential is replaced. Clocks differ
// and requests take time.
const renewBefore = 3 * time.Minute

func newCache[T any](now func() time.Time, fetch func(context.Context) (credential[T], error)) *cache[T] {
	return &cache[T]{fetch: fetch, now: now}
}

// get returns the cached credential or fetches a new one.
func (c *cache[T]) get(ctx context.Context) (T, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	if c.have && now.Before(c.renew) {
		return c.cur.value, nil
	}
	fresh, err := c.fetch(ctx)
	if err != nil {
		var none T
		return none, err
	}
	// A very short lifetime still has to be useful for a moment.
	margin := max(0, min(renewBefore, fresh.expires.Sub(now)/4))
	c.cur, c.have, c.renew = fresh, true, fresh.expires.Add(-margin)
	return fresh.value, nil
}

// drop forgets the credential after the receiver refused it.
func (c *cache[T]) drop() {
	c.mu.Lock()
	defer c.mu.Unlock()
	var none credential[T]
	c.cur, c.have = none, false
}

// tokenAnswer is the common part of the OAuth answers of Entra, Azure instance
// metadata and Google.
type tokenAnswer struct {
	AccessToken string  `json:"access_token"`
	ExpiresIn   seconds `json:"expires_in"`
	ExpiresOn   seconds `json:"expires_on"` // Unix time, Azure instance metadata only
}

// seconds accepts a number or a string. Azure instance metadata sends strings.
type seconds int64

func (s *seconds) UnmarshalJSON(b []byte) error {
	text := strings.Trim(string(b), `"`)
	if text == "" || text == "null" {
		*s = 0
		return nil
	}
	n, err := strconv.ParseInt(text, 10, 64)
	if err != nil {
		return errors.New("not a number of seconds")
	}
	*s = seconds(n)
	return nil
}

// parseToken reads a token answer. Its errors do not repeat any part of it.
func parseToken(service string, body []byte, now time.Time) (credential[secret], error) {
	var a tokenAnswer
	if err := json.Unmarshal(body, &a); err != nil || a.AccessToken == "" || !headerSafe(a.AccessToken) {
		return credential[secret]{}, fmt.Errorf("%s: the answer holds no usable access token", service)
	}
	const most = 24 * 3600
	life := time.Duration(min(max(a.ExpiresIn, 0), most)) * time.Second
	expires := now.Add(life)
	if a.ExpiresOn > 0 {
		// expires_in counts from the moment of issue, and the token may have been
		// cached by the metadata service since then.
		if on := time.Unix(int64(a.ExpiresOn), 0); on.Before(now.Add(most * time.Second)) {
			expires = on
		}
	}
	return credential[secret]{value: secret(a.AccessToken), expires: expires}, nil
}

// headerSafe reports whether s can be sent in a header without changing it.
func headerSafe(s string) bool {
	for i := range len(s) {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// bearer adds a token to a request.
func bearer(ctx context.Context, req *http.Request, tokens *cache[secret]) error {
	t, err := tokens.get(ctx)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+string(t))
	return nil
}
