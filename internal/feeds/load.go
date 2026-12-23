package feeds

import (
	"cmp"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// Limits for one list. The upstream file has about 2,000 rows and 750 kB.
const (
	MaxBytes = 8 << 20
	maxRows  = 20_000
	maxField = 2_048
)

// Header is the first row a list must have.
var Header = []string{"type", "value", "confidence", "context", "actor", "source", "source_url", "reported", "review_by", "framework"}

// addressLife is how long an address counts when the list gives no review date.
// It is the period upstream uses in its own review dates.
const addressLife = 180 * 24 * time.Hour

// Load reads a list in the format of ThreatDefence/agentic-attack-detections. It
// is strict: a list with a surprise in it is refused as a whole, because a part
// of a list looks like a complete one.
func Load(r io.Reader) (*Set, error) {
	limited := &io.LimitedReader{R: r, N: MaxBytes + 1}
	cr := csv.NewReader(limited)
	cr.FieldsPerRecord = len(Header)
	cr.ReuseRecord = true

	first, err := cr.Read()
	if err != nil {
		return nil, fmt.Errorf("feeds: header: %w", err)
	}
	if !slices.Equal(first, Header) {
		return nil, errors.New("feeds: the header row is not the expected one")
	}
	s := &Set{
		prefixes: map[netip.Prefix]Indicator{},
		domains:  map[string]Indicator{},
		exactUA:  map[string]Indicator{},
		counts:   map[string]int{},
	}
	for rows := 0; ; rows++ {
		rec, err := cr.Read()
		if limited.N <= 0 {
			return nil, fmt.Errorf("feeds: larger than %d bytes", MaxBytes)
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("feeds: %w", err)
		}
		line, _ := cr.FieldPos(0)
		if rows >= maxRows {
			return nil, fmt.Errorf("feeds: more than %d rows", maxRows)
		}
		ind, err := parseRow(rec)
		if err == nil {
			err = s.add(ind)
		}
		if err != nil {
			return nil, fmt.Errorf("feeds: line %d: %w", line, err)
		}
		s.counts[ind.Kind]++
		if ind.Reported.After(s.newest) {
			s.newest = ind.Reported
		}
	}
	// The strongest entry is tried first. The rest of the order only has to be
	// the same on every run.
	slices.SortFunc(s.partUA, func(a, b uaPattern) int {
		return cmp.Or(
			cmp.Compare(confidenceRank[b.ind.Confidence], confidenceRank[a.ind.Confidence]),
			cmp.Compare(len(b.lower), len(a.lower)),
			cmp.Compare(a.lower, b.lower))
	})
	return s, nil
}

func parseRow(rec []string) (Indicator, error) {
	for i, f := range rec {
		if len(f) > maxField {
			return Indicator{}, fmt.Errorf("%s is longer than %d bytes", Header[i], maxField)
		}
		if !utf8.ValidString(f) || strings.ContainsFunc(f, isControl) {
			return Indicator{}, fmt.Errorf("%s has characters that are not text", Header[i])
		}
	}
	// A record is one string that its fields point into. Copying what is kept
	// lets the long context column go.
	ind := Indicator{
		Kind:       strings.Clone(rec[0]),
		Value:      strings.Clone(rec[1]),
		Confidence: strings.Clone(rec[2]),
		Source:     strings.Clone(rec[5]),
		SourceURL:  strings.Clone(rec[6]),
		Framework:  strings.Join(strings.Fields(rec[9]), " "),
	}
	if !plainWord(ind.Kind) {
		return ind, errors.New("bad type")
	}
	if ind.Value == "" {
		return ind, errors.New("value is empty")
	}
	if confidenceRank[ind.Confidence] == 0 {
		return ind, errors.New("confidence must be high, medium or low")
	}
	if ind.Framework == "" {
		return ind, errors.New("framework is empty")
	}
	var err error
	if ind.Reported, err = parseDate(rec[7]); err != nil {
		return ind, fmt.Errorf("reported: %w", err)
	}
	if ind.ReviewBy, err = parseDate(rec[8]); err != nil {
		return ind, fmt.Errorf("review_by: %w", err)
	}
	if ind.ReviewBy.IsZero() && (ind.Kind == KindIPv4 || ind.Kind == KindIPv6) {
		if ind.Reported.IsZero() {
			return ind, errors.New("an address needs a date")
		}
		ind.ReviewBy = ind.Reported.Add(addressLife)
	}
	return ind, nil
}

func isControl(r rune) bool { return r < 0x20 || r == 0x7f }

func plainWord(s string) bool {
	if s == "" || len(s) > 32 {
		return false
	}
	return !strings.ContainsFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_')
	})
}

func parseDate(v string) (time.Time, error) {
	if v == "" {
		return time.Time{}, nil
	}
	t, err := time.Parse(time.DateOnly, v)
	if err != nil {
		return time.Time{}, errors.New("not a date of the form 2006-01-02")
	}
	return t, nil
}
