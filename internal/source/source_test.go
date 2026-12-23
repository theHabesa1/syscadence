package source

import (
	"bufio"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/theHabesa1/syscadence/internal/event"
)

func TestReadSkipsBadLines(t *testing.T) {
	good := `{"time":"2026-12-01T00:00:00Z","kind":"exec","host":{"name":"h"},"proc":{"pid":1}}`
	in := good + "\n\nnot json\n" + `{"time":"2026-12-01T00:00:00Z","kind":"exec","host":{}}` + "\n" + good
	var got []event.Event
	var bad []int
	err := Read(context.Background(), strings.NewReader(in), Native{}, func(e event.Event) { got = append(got, e) },
		func(line int, err error) { bad = append(bad, line) })
	if err != nil || len(got) != 2 || len(bad) != 2 || bad[0] != 3 || bad[1] != 4 {
		t.Fatalf("%d events, bad lines %v, err %v", len(got), bad, err)
	}
}

func TestReadRejectsEndlessLine(t *testing.T) {
	err := Read(context.Background(), strings.NewReader(strings.Repeat("x", MaxLine+10)), Native{}, func(event.Event) {}, nil)
	if err == nil || !strings.Contains(err.Error(), "longer than") {
		t.Fatalf("err = %v", err)
	}
}

func TestFollow(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "log")
	write := func(s string) {
		t.Helper()
		f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if _, err := f.WriteString(s); err != nil {
			t.Fatal(err)
		}
	}
	write("old\n")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	r := Follow(ctx, path, false)
	r.(*follower).poll = 5 * time.Millisecond
	defer r.Close()

	lines := make(chan string)
	go func() {
		defer close(lines)
		sc := bufio.NewScanner(r)
		for sc.Scan() {
			lines <- sc.Text()
		}
	}()
	expect := func(want string) {
		t.Helper()
		select {
		case got := <-lines:
			if got != want {
				t.Fatalf("got %q, want %q", got, want)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("no line, want %q", want)
		}
	}
	time.Sleep(100 * time.Millisecond) // let it reach the end of the old content
	write("one\ntwo\n")
	expect("one")
	expect("two")

	// Truncated in place, shorter than before.
	if err := os.Truncate(path, 0); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	write("three\n")
	expect("three")

	// Rotated by rename. Windows refuses to rename an open file; there the
	// rotation case is covered by the CI run on Linux.
	write("half")
	time.Sleep(50 * time.Millisecond)
	if err := os.Rename(path, path+".1"); err != nil {
		t.Logf("rename of an open file is not possible here: %v", err)
		return
	}
	write("four\n")
	expect("half")
	expect("four")

	cancel()
	if _, open := <-lines; open {
		t.Fatal("reader did not end with its context")
	}
}

func TestFollowWaitsForTheFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "later")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	r := Follow(ctx, path, false)
	r.(*follower).poll = 5 * time.Millisecond
	defer r.Close()
	go func() {
		time.Sleep(50 * time.Millisecond)
		os.WriteFile(path, []byte("first\n"), 0o600)
	}()
	line, err := bufio.NewReader(r).ReadString('\n')
	if err != nil || line != "first\n" {
		t.Fatalf("%q, %v", line, err)
	}
}
