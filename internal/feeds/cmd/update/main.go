// Command update replaces the pinned copy of the ThreatDefence indicator list.
//
//	go run ./internal/feeds/cmd/update -commit <40 hex digits>
//
// It takes a full commit id, not a branch or a tag, so that the result can be
// reproduced and reviewed. It changes only two files, and leaves both as they
// were when anything is wrong with the download.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/theHabesa1/syscadence/internal/feeds"
)

const (
	repository = "ThreatDefence/agentic-attack-detections"
	rawHost    = "https://raw.githubusercontent.com"
	listPath   = "iocs/indicators.csv"
)

func main() {
	commit := flag.String("commit", "", "full commit id in "+repository)
	dir := flag.String("dir", "feeds/threatdefence", "folder of the pinned copy")
	flag.Parse()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	u := updater{base: rawHost, client: newClient(), now: time.Now}
	if err := u.run(ctx, *commit, *dir); err != nil {
		fmt.Fprintln(os.Stderr, "update:", err)
		os.Exit(1)
	}
}

type updater struct {
	base   string
	client *http.Client
	now    func() time.Time
}

func newClient() *http.Client {
	return &http.Client{
		Timeout: time.Minute,
		// The raw host answers directly. A redirect would mean that the content
		// comes from somewhere else than the pinned commit.
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("unexpected redirect")
		},
	}
}

var commitRE = regexp.MustCompile(`^[0-9a-f]{40}$`)

func (u updater) run(ctx context.Context, commit, dir string) error {
	if !commitRE.MatchString(commit) {
		return errors.New("-commit must be a full commit id of 40 lower-case hex digits")
	}
	licence, err := u.fetch(ctx, commit, "LICENSE", 64<<10)
	if err != nil {
		return err
	}
	// Other terms need a person to decide whether the list may still be shipped.
	if !strings.HasPrefix(string(licence), "MIT License\n") {
		return errors.New("the licence of the source is no longer the MIT License; do not import before it was reviewed")
	}
	list, err := u.fetch(ctx, commit, listPath, feeds.MaxBytes)
	if err != nil {
		return err
	}
	set, err := feeds.Load(strings.NewReader(string(list)))
	if err != nil {
		return err
	}
	if len(set.Counts()) == 0 {
		return errors.New("the list is empty")
	}
	if err := writeFile(filepath.Join(dir, "indicators.csv"), list); err != nil {
		return err
	}
	return writeFile(filepath.Join(dir, "SOURCE.md"), []byte(sourceNote(commit, u.now(), list, set)))
}

func (u updater) fetch(ctx context.Context, commit, path string, limit int64) ([]byte, error) {
	url := u.base + "/" + repository + "/" + commit + "/" + path
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := u.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", url, resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", url, err)
	}
	if int64(len(body)) > limit {
		return nil, fmt.Errorf("%s: larger than %d bytes", url, limit)
	}
	return body, nil
}

// sourceNote is the text of SOURCE.md. A test compares it with the committed
// file, so that the note cannot drift from the list.
func sourceNote(commit string, imported time.Time, list []byte, set *feeds.Set) string {
	sum := sha256.Sum256(list)
	counts := set.Counts()
	kinds := make([]string, 0, len(counts))
	total := 0
	for k, n := range counts {
		kinds = append(kinds, k)
		total += n
	}
	slices.Sort(kinds)

	var b strings.Builder
	fmt.Fprintf(&b, `# Source of indicators.csv

This file is written by `+"`internal/feeds/cmd/update`"+`. Do not edit it or the list by hand.

| | |
|---|---|
| Repository | <https://github.com/%[1]s> |
| File | `+"`%[2]s`"+` |
| Commit | `+"`%[3]s`"+` |
| Imported on | %[4]s |
| Newest report in the list | %[5]s |
| Licence | MIT, Copyright (c) 2026 ThreatDefence Pty Ltd and contributors. The full text is in THIRD_PARTY_NOTICES.md |
| SHA-256 | `+"`%[6]s`"+` |
| Rows | %[7]d |

`, repository, listPath, commit, imported.UTC().Format(time.DateOnly), set.Newest().Format(time.DateOnly), hex.EncodeToString(sum[:]), total)

	b.WriteString("| Type | Rows |\n|---|---|\n")
	for _, k := range kinds {
		fmt.Fprintf(&b, "| `%s` | %d |\n", k, counts[k])
	}
	b.WriteString(`
The copy is complete and unchanged. Each row names who reported it in the columns ` + "`source` and `source_url`" + `. The list has no field that limits redistribution.

How Syscadence uses it:

- Only the types ` + "`ipv4`, `ipv6`, `domain` and `user_agent`" + ` are matched. The other rows are checked and counted.
- An address stops matching after its ` + "`review_by`" + ` date. An address without one stops 180 days after it was reported.
- The confidence is shown as published. Entries of low confidence never label a session, because the source uses that level for services that everybody uses, such as model providers.
- A match supports other evidence and names a framework. It never raises an alert alone.

To update, choose a commit, run ` + "`go run ./internal/feeds/cmd/update -commit <id>`" + `, and read the difference before you commit it.
`)
	return b.String()
}

// writeFile replaces a file in one step, so that an interrupted run does not
// leave half a list behind.
func writeFile(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".update-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // fails after the rename, which is fine
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
