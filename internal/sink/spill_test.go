package sink

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func lines(from, to int) [][]byte {
	var out [][]byte
	for i := from; i < to; i++ {
		out = append(out, fmt.Appendf(nil, "line-%04d", i))
	}
	return out
}

func wantLines(t *testing.T, s *spill, n int, want [][]byte) int64 {
	t.Helper()
	got, length, err := s.peek(n, 100, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(bytes.Join(got, []byte(",")), bytes.Join(want, []byte(","))) {
		t.Fatalf("got %s, want %s", got, want)
	}
	return length
}

func TestSpillCompactsWhileABatchIsOut(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s")
	s, err := openSpill(path, 300) // thirty lines of ten bytes
	if err != nil {
		t.Fatal(err)
	}
	if err := s.append(lines(0, 30)); err != nil {
		t.Fatal(err)
	}
	length := wantLines(t, s, 10, lines(0, 10))
	if err := s.advance(10, length); err != nil {
		t.Fatal(err)
	}
	// Batch 10 to 19 is being sent when new lines arrive and force a rewrite.
	length = wantLines(t, s, 10, lines(10, 20))
	if err := s.append(lines(30, 40)); err != nil {
		t.Fatal(err)
	}
	if s.pos != 0 || s.size != 300 {
		t.Fatalf("not compacted: %+v", s)
	}
	if err := s.append(lines(40, 41)); !errors.Is(err, errSpillFull) {
		t.Errorf("limit not enforced: %v", err)
	}
	if err := s.advance(10, length); err != nil {
		t.Fatal(err)
	}
	wantLines(t, s, 100, lines(20, 40))

	// A new run finds the same after compaction.
	if err := s.compact(); err != nil {
		t.Fatal(err)
	}
	again, err := openSpill(path, 300)
	if err != nil {
		t.Fatal(err)
	}
	wantLines(t, again, 100, lines(20, 40))
}

func TestSpillPeekStopsAtByteLimit(t *testing.T) {
	s, err := openSpill(filepath.Join(t.TempDir(), "s"), 1000)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.append(lines(0, 20)); err != nil {
		t.Fatal(err)
	}
	if got, _, err := s.peek(20, 100, 25); err != nil || len(got) != 3 {
		t.Errorf("%d lines, %v", len(got), err)
	}
}

func TestSpillRefusesLinks(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("keep me\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("no symbolic links here: %v", err)
	}
	if _, err := openSpill(link, 1000); err == nil {
		t.Error("a symbolic link was accepted")
	}
}

func FuzzSpillFile(f *testing.F) {
	f.Add([]byte("a\nb\n"), uint8(1))
	f.Add([]byte("\n\n\x00half"), uint8(5))
	f.Add([]byte(`{"id":"x"}`+"\n"), uint8(0))
	f.Fuzz(func(t *testing.T, content []byte, n uint8) {
		path := filepath.Join(t.TempDir(), "s")
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
		s, err := openSpill(path, 1<<20)
		if err != nil {
			t.Fatal(err)
		}
		seen := 0
		for total := s.lines; s.lines > 0; {
			got, length, err := s.peek(int(n)+1, 16, 64)
			if err != nil || len(got) == 0 || seen > total {
				t.Fatalf("%d lines, %v", len(got), err)
			}
			for _, l := range got {
				if len(l) > 16 {
					t.Fatalf("line of %d bytes", len(l))
				}
			}
			seen += len(got)
			if err := s.advance(len(got), length); err != nil {
				t.Fatal(err)
			}
		}
	})
}
