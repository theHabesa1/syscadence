package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/theHabesa1/syscadence/feeds/threatdefence"
	"github.com/theHabesa1/syscadence/internal/feeds"
)

const (
	commit  = "0123456789abcdef0123456789abcdef01234567"
	licence = "MIT License\n\nCopyright (c) 2026 Example\n"
	row     = "ipv4,198.51.100.7,high,c,a,s,https://example.com,2026-12-01,2027-05-30,artex\n"
)

var list = strings.Join(feeds.Header, ",") + "\n" + row

func fixedNow() time.Time { return time.Date(2026, 12, 23, 1, 2, 3, 0, time.UTC) }

// serve plays the raw host.
func serve(t *testing.T, files map[string]string) updater {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/"+repository+"/"+commit+"/moved" {
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
			return
		}
		body, ok := files[strings.TrimPrefix(r.URL.Path, "/"+repository+"/"+commit+"/")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return updater{base: srv.URL, client: newClient(), now: fixedNow}
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestRunWritesBothFiles(t *testing.T) {
	dir := t.TempDir()
	u := serve(t, map[string]string{"LICENSE": licence, listPath: list})
	if err := u.run(context.Background(), commit, dir); err != nil {
		t.Fatal(err)
	}
	if got := read(t, filepath.Join(dir, "indicators.csv")); got != list {
		t.Errorf("list = %q", got)
	}
	note := read(t, filepath.Join(dir, "SOURCE.md"))
	for _, want := range []string{commit, "2026-12-23", "2026-12-01", "| `ipv4` | 1 |", "MIT"} {
		if !strings.Contains(note, want) {
			t.Errorf("SOURCE.md does not contain %q", want)
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 2 {
		t.Errorf("files left behind: %v, %v", entries, err)
	}
}

func TestRunKeepsOldFilesOnError(t *testing.T) {
	tests := map[string]struct {
		commit string
		files  map[string]string
	}{
		"branch name":     {"main", map[string]string{"LICENSE": licence, listPath: list}},
		"short commit":    {commit[:12], map[string]string{"LICENSE": licence, listPath: list}},
		"path in commit":  {"../../" + commit[:34], map[string]string{"LICENSE": licence, listPath: list}},
		"no list":         {commit, map[string]string{"LICENSE": licence}},
		"no licence":      {commit, map[string]string{listPath: list}},
		"other licence":   {commit, map[string]string{"LICENSE": "Elastic License 2.0\n", listPath: list}},
		"other header":    {commit, map[string]string{"LICENSE": licence, listPath: "a,b\n1,2\n"}},
		"private address": {commit, map[string]string{"LICENSE": licence, listPath: strings.Replace(list, "198.51.100.7", "10.0.0.1", 1)}},
		"only a header":   {commit, map[string]string{"LICENSE": licence, listPath: strings.TrimSuffix(list, row)}},
		"too large":       {commit, map[string]string{"LICENSE": licence, listPath: list + strings.Repeat(row, feeds.MaxBytes/len(row)+1)}},
	}
	for name, c := range tests {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			for _, f := range []string{"indicators.csv", "SOURCE.md"} {
				if err := os.WriteFile(filepath.Join(dir, f), []byte("old"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if err := serve(t, c.files).run(context.Background(), c.commit, dir); err == nil {
				t.Fatal("accepted")
			}
			for _, f := range []string{"indicators.csv", "SOURCE.md"} {
				if got := read(t, filepath.Join(dir, f)); got != "old" {
					t.Errorf("%s was changed", f)
				}
			}
		})
	}
}

func TestFetchRefusesRedirect(t *testing.T) {
	u := serve(t, nil)
	if _, err := u.fetch(context.Background(), commit, "moved", 100); err == nil {
		t.Error("followed a redirect")
	}
}

// TestCommittedNote proves that SOURCE.md describes the list that ships.
func TestCommittedNote(t *testing.T) {
	set, err := feeds.Default()
	if err != nil {
		t.Fatal(err)
	}
	note := read(t, filepath.FromSlash("../../../../feeds/threatdefence/SOURCE.md"))
	id := regexp.MustCompile("(?m)^\\| Commit \\| `([0-9a-f]{40})` \\|$").FindStringSubmatch(note)
	day := regexp.MustCompile(`(?m)^\| Imported on \| (\d{4}-\d{2}-\d{2}) \|$`).FindStringSubmatch(note)
	if id == nil || day == nil {
		t.Fatal("SOURCE.md has no commit or no import date")
	}
	imported, err := time.Parse(time.DateOnly, day[1])
	if err != nil {
		t.Fatal(err)
	}
	if want := sourceNote(id[1], imported, []byte(threatdefence.IndicatorsCSV), set); note != want {
		t.Error("SOURCE.md does not describe indicators.csv; run internal/feeds/cmd/update")
	}
}
