// Package feeds reads imported indicator lists and answers whether an address,
// a name or a user agent is on them.
//
// An indicator is a label, not a verdict. Addresses are reassigned, and tools
// share hosting and model providers with everybody else. The engine therefore
// uses a hit to name a framework and to support other evidence, never to raise
// an alert.
package feeds

import (
	"cmp"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/theHabesa1/syscadence/feeds/threatdefence"
)

// Kinds of indicator that a Set can match. The names are the upstream ones.
// Rows of other kinds are checked and counted, but not kept.
const (
	KindIPv4      = "ipv4"
	KindIPv6      = "ipv6"
	KindDomain    = "domain"
	KindUserAgent = "user_agent"
)

// Confidence values, as published by the source.
const (
	High   = "high"
	Medium = "medium"
	Low    = "low"
)

// Indicator is one entry of a list.
type Indicator struct {
	Value string
	Kind  string
	// Framework is the upstream folder name of the tool, such as "artex". An
	// entry that belongs to several tools has several names, split by spaces.
	Framework  string
	Confidence string // high, medium or low; copied from the source, never raised
	Source     string // who reported it
	SourceURL  string
	Reported   time.Time // zero when the source gives no date
	// ReviewBy is the last day the source stands behind the entry. After it the
	// entry no longer matches. Zero means no expiry.
	ReviewBy time.Time
}

// Expired reports whether the entry is out of date at the given time. The review
// day itself still counts.
func (i Indicator) Expired(at time.Time) bool {
	return !i.ReviewBy.IsZero() && !at.Before(i.ReviewBy.AddDate(0, 0, 1))
}

// displayNames are the names used by the catalogue, so that a label from a list
// and a label from an artefact read the same.
var displayNames = map[string]string{
	"artex":         "ARTEX",
	"pentagi":       "PentAGI",
	"hexstrike":     "HexStrike",
	"strix":         "Strix",
	"pentestgpt":    "PentestGPT",
	"cyberstrikeai": "CyberStrikeAI",
}

// Label names the tools of an entry for an analyst.
func (i Indicator) Label() string {
	names := strings.Fields(i.Framework)
	for n, name := range names {
		if d, ok := displayNames[name]; ok {
			names[n] = d
		}
	}
	return strings.Join(names, ", ")
}

// Set is a list that is ready to be searched. It does not change after Load and
// is safe for concurrent use.
type Set struct {
	prefixes map[netip.Prefix]Indicator
	bits4    []int // prefix lengths in use, longest first
	bits6    []int
	domains  map[string]Indicator
	exactUA  map[string]Indicator // by lower-case value
	partUA   []uaPattern
	counts   map[string]int
	newest   time.Time
}

type uaPattern struct {
	lower string
	ind   Indicator
}

// Default returns the list that is built into the program.
func Default() (*Set, error) { return loadDefault() }

var loadDefault = sync.OnceValues(func() (*Set, error) {
	return Load(strings.NewReader(threatdefence.IndicatorsCSV))
})

// Counts returns the number of rows per kind, including kinds that are not
// matched.
func (s *Set) Counts() map[string]int {
	out := make(map[string]int, len(s.counts))
	for k, n := range s.counts {
		out[k] = n
	}
	return out
}

// Newest returns the latest report date in the list.
func (s *Set) Newest() time.Time { return s.newest }

// MatchIP looks up an address. The longest matching network wins.
func (s *Set) MatchIP(ip string, at time.Time) (Indicator, bool) {
	if s == nil || len(ip) > 64 {
		return Indicator{}, false
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return Indicator{}, false
	}
	addr = addr.Unmap().WithZone("")
	lengths := s.bits6
	if addr.Is4() {
		lengths = s.bits4
	}
	for _, bits := range lengths {
		p, err := addr.Prefix(bits)
		if err != nil {
			continue
		}
		if ind, ok := s.prefixes[p]; ok && !ind.Expired(at) {
			return ind, true
		}
	}
	return Indicator{}, false
}

// maxDomain is the longest name DNS allows.
const maxDomain = 253

// MatchDomain looks up a host name and its parent domains. The closest listed
// name wins.
func (s *Set) MatchDomain(name string, at time.Time) (Indicator, bool) {
	name = strings.TrimSuffix(name, ".")
	if s == nil || name == "" || len(name) > maxDomain {
		return Indicator{}, false
	}
	name = strings.ToLower(name)
	for {
		if ind, ok := s.domains[name]; ok && !ind.Expired(at) {
			return ind, true
		}
		_, parent, ok := strings.Cut(name, ".")
		if !ok {
			return Indicator{}, false
		}
		name = parent
	}
}

// maxUserAgent bounds the work for one lookup. Longer values are cut, not
// refused: an attacker must not be able to avoid a match by padding.
const maxUserAgent = 4096

// MatchUserAgent looks up a user agent. An entry of medium or high confidence
// may also be a part of the value, because tools append their name to a browser
// string or add a version. Letter case is ignored.
func (s *Set) MatchUserAgent(ua string, at time.Time) (Indicator, bool) {
	if s == nil {
		return Indicator{}, false
	}
	if len(ua) > maxUserAgent {
		ua = ua[:maxUserAgent]
	}
	ua = strings.ToLower(strings.TrimSpace(ua))
	if ua == "" {
		return Indicator{}, false
	}
	if ind, ok := s.exactUA[ua]; ok && !ind.Expired(at) {
		return ind, true
	}
	for _, p := range s.partUA {
		if !p.ind.Expired(at) && containsWord(ua, p.lower) {
			return p.ind, true
		}
	}
	return Indicator{}, false
}

// Lookup is the form the engine wants. It leaves out entries of low confidence:
// the source uses that level for services that everybody uses, such as model
// providers and request bins, and for addresses that were seen long ago.
// Labelling a session with an attack tool for one of those would be wrong.
func (s *Set) Lookup(ip, domain string, at time.Time) (name, confidence string, ok bool) {
	ind, ok := s.MatchDomain(domain, at)
	if !ok || ind.Confidence == Low {
		ind, ok = s.MatchIP(ip, at)
	}
	if !ok || ind.Confidence == Low {
		return "", "", false
	}
	return ind.Label(), ind.Confidence, true
}

// containsWord reports whether part occurs in s and does not start or end inside
// a longer word. A part that ends in "-" or "/" is a prefix by design.
func containsWord(s, part string) bool {
	for from := 0; from <= len(s)-len(part); {
		i := strings.Index(s[from:], part)
		if i < 0 {
			return false
		}
		start, end := from+i, from+i+len(part)
		if (start == 0 || !wordByte(s[start-1])) &&
			(end == len(s) || !wordByte(s[end]) || !wordByte(part[len(part)-1]) || part[len(part)-1] == '-') {
			return true
		}
		from = start + 1
	}
	return false
}

func wordByte(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b == '-' || b == '_'
}

func (s *Set) add(ind Indicator) error {
	switch ind.Kind {
	case KindIPv4, KindIPv6:
		return s.addAddress(ind)
	case KindDomain:
		return s.addDomain(ind)
	case KindUserAgent:
		s.addUserAgent(ind)
	}
	return nil
}

func (s *Set) addAddress(ind Indicator) error {
	p, err := parsePrefix(ind.Value)
	if err != nil {
		return err
	}
	if p.Addr().Is4() != (ind.Kind == KindIPv4) {
		return errors.New("the address does not fit its type")
	}
	keepStronger(s.prefixes, p, ind)
	lengths := &s.bits6
	if p.Addr().Is4() {
		lengths = &s.bits4
	}
	if !slices.Contains(*lengths, p.Bits()) {
		*lengths = append(*lengths, p.Bits())
		slices.SortFunc(*lengths, func(a, b int) int { return cmp.Compare(b, a) })
	}
	return nil
}

// Networks wider than these are refused. A mistake upstream must not label half
// of the internet.
const (
	minBits4 = 16
	minBits6 = 48
)

func parsePrefix(v string) (netip.Prefix, error) {
	var p netip.Prefix
	if strings.Contains(v, "/") {
		var err error
		if p, err = netip.ParsePrefix(v); err != nil {
			return p, errors.New("not a network")
		}
	} else {
		addr, err := netip.ParseAddr(v)
		if err != nil || addr.Zone() != "" {
			return p, errors.New("not an address")
		}
		p = netip.PrefixFrom(addr, addr.BitLen())
	}
	p = p.Masked()
	a := p.Addr()
	if a.Is4In6() {
		return p, errors.New("write IPv4 addresses in IPv4 form")
	}
	if !a.IsGlobalUnicast() || a.IsPrivate() {
		return p, errors.New("not a public address")
	}
	if a.Is4() && p.Bits() < minBits4 || a.Is6() && p.Bits() < minBits6 {
		return p, errors.New("the network is too wide")
	}
	return p, nil
}

func (s *Set) addDomain(ind Indicator) error {
	name := strings.ToLower(strings.TrimSuffix(ind.Value, "."))
	// A single label would match a whole top-level domain.
	if len(name) > maxDomain || !strings.Contains(name, ".") || strings.Contains(name, "..") ||
		strings.HasPrefix(name, ".") || strings.ContainsAny(name, " */:@\\") {
		return errors.New("not a full domain name")
	}
	keepStronger(s.domains, name, ind)
	return nil
}

// minPartUA is the shortest user agent that is also searched for inside others.
const minPartUA = 8

func (s *Set) addUserAgent(ind Indicator) {
	lower := strings.ToLower(ind.Value)
	keepStronger(s.exactUA, lower, ind)
	// Entries that begin like a browser are complete values, and some of them
	// are ordinary browsers. Searching for them inside others would hit everyone.
	if ind.Confidence != Low && len(lower) >= minPartUA && !strings.HasPrefix(lower, "mozilla/") {
		s.partUA = append(s.partUA, uaPattern{lower, ind})
	}
}

var confidenceRank = map[string]int{Low: 1, Medium: 2, High: 3}

func keepStronger[K comparable](m map[K]Indicator, key K, ind Indicator) {
	if old, ok := m[key]; !ok || confidenceRank[ind.Confidence] > confidenceRank[old.Confidence] {
		m[key] = ind
	}
}
