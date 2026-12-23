package sensor

import (
	"context"
	"net/netip"
	"strings"
	"sync"
	"time"
)

const (
	modelRefresh = 5 * time.Minute
	modelKeep    = time.Hour
	modelTimeout = 5 * time.Second
	maxModelIPs  = 4096
)

// modelIndex maps addresses to the model API that was last seen behind them. The
// kernel sees addresses and not names, so this is how a connect event gets its
// Net.Domain.
//
// The answer is approximate, in both directions:
//
//   - Most model APIs sit behind a content delivery network. The same address
//     can serve unrelated sites, and a connection to one of them gets the label
//     too. That is why the engine gives model traffic a capped weight and never
//     raises a verdict from it alone.
//   - The host may be given other addresses than the ones resolved here, and
//     names with a customer or region part (name.openai.azure.com, Bedrock) cannot
//     be listed in advance. A connection without a label proves nothing.
//   - A proxy hides the destination completely.
type modelIndex struct {
	resolver Resolver
	domains  []string

	mu   sync.RWMutex
	byIP map[netip.Addr]modelEntry
}

type modelEntry struct {
	domain string
	seen   time.Time
}

func newModelIndex(r Resolver, domains []string) *modelIndex {
	x := &modelIndex{resolver: r, byIP: map[netip.Addr]modelEntry{}}
	for _, d := range domains {
		if !sharedFrontEnd(d) {
			x.domains = append(x.domains, d)
		}
	}
	return x
}

// sharedFrontEnd names the hosts whose addresses say nothing at all: Google
// serves every googleapis.com name, storage and logging included, from the same
// front ends. Labelling them would mark each Google Cloud machine as an agent.
func sharedFrontEnd(domain string) bool {
	return domain == "googleapis.com" || strings.HasSuffix(domain, ".googleapis.com")
}

// lookup returns the model API behind addr, or "".
func (x *modelIndex) lookup(addr netip.Addr) string {
	x.mu.RLock()
	defer x.mu.RUnlock()
	return x.byIP[addr].domain
}

// run resolves the names now and then every few minutes until ctx ends.
func (x *modelIndex) run(ctx context.Context) {
	t := time.NewTicker(modelRefresh)
	defer t.Stop()
	for {
		x.refresh(ctx, time.Now())
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// refresh resolves each name once. Addresses stay valid for a while after they
// disappear from the answers, because balancers rotate them. Failures are
// normal: many hosts cannot resolve some of these names.
func (x *modelIndex) refresh(ctx context.Context, now time.Time) {
	for _, domain := range x.domains {
		if ctx.Err() != nil {
			return
		}
		c, cancel := context.WithTimeout(ctx, modelTimeout)
		addrs, err := x.resolver.LookupNetIP(c, "ip", domain)
		cancel()
		if err != nil {
			continue
		}
		x.mu.Lock()
		for _, a := range addrs {
			// Filters and split DNS answer with local addresses.
			a = a.Unmap()
			if !a.IsGlobalUnicast() || a.IsPrivate() {
				continue
			}
			if _, known := x.byIP[a]; known || len(x.byIP) < maxModelIPs {
				x.byIP[a] = modelEntry{domain, now}
			}
		}
		x.mu.Unlock()
	}
	x.mu.Lock()
	for a, e := range x.byIP {
		if now.Sub(e.seen) > modelKeep {
			delete(x.byIP, a)
		}
	}
	x.mu.Unlock()
}
