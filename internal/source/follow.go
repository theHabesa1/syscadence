package source

import (
	"context"
	"errors"
	"io"
	"os"
	"time"
)

// Follow returns a reader that keeps reading a log file as it grows, like
// "tail -F": it survives rotation (the path names a new file) and truncation,
// and waits for a file that does not exist yet. Reading ends with io.EOF when
// ctx is done.
//
// With fromStart false an existing file is read from its end, so that a restart
// does not report old activity again.
func Follow(ctx context.Context, path string, fromStart bool) io.ReadCloser {
	return &follower{ctx: ctx, path: path, fromStart: fromStart, poll: 250 * time.Millisecond}
}

type follower struct {
	ctx       context.Context
	path      string
	fromStart bool
	poll      time.Duration
	f         *os.File
	pos       int64
	last      byte // last byte delivered
	pending   bool // a newline must be inserted before the next file's data
}

func (t *follower) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for {
		if t.pending {
			t.pending, t.last = false, '\n'
			p[0] = '\n'
			return 1, nil
		}
		if t.f == nil {
			if err := t.open(); err != nil {
				return 0, err
			}
		}
		if t.f != nil {
			n, err := t.f.Read(p)
			if n > 0 {
				t.pos += int64(n)
				t.last = p[n-1]
				return n, nil
			}
			if err != nil && !errors.Is(err, io.EOF) {
				return 0, err
			}
			t.checkRotation()
			if t.f == nil || t.pending {
				continue
			}
		}
		select {
		case <-t.ctx.Done():
			return 0, io.EOF
		case <-time.After(t.poll):
		}
	}
}

func (t *follower) open() error {
	f, err := os.Open(t.path)
	if errors.Is(err, os.ErrNotExist) {
		t.fromStart = true // whatever appears later is new
		return nil
	}
	if err != nil {
		return err
	}
	t.pos = 0
	if !t.fromStart {
		if t.pos, err = f.Seek(0, io.SeekEnd); err != nil {
			f.Close()
			return err
		}
	}
	t.f, t.fromStart = f, true
	return nil
}

// checkRotation runs at the end of the current file. The old file has been read
// completely by then, so nothing is lost when a new one takes its place.
func (t *follower) checkRotation() {
	cur, err := t.f.Stat()
	if err != nil {
		t.drop()
		return
	}
	if cur.Size() < t.pos { // truncated in place (copytruncate)
		if _, err := t.f.Seek(0, io.SeekStart); err != nil {
			t.drop()
			return
		}
		t.pos = 0
		t.endLine()
		return
	}
	now, err := os.Stat(t.path)
	if err == nil && !os.SameFile(cur, now) && cur.Size() == t.pos {
		t.drop()
	}
}

func (t *follower) drop() {
	t.f.Close()
	t.f = nil
	t.endLine()
}

// endLine keeps a half-written last line from joining the next file's first.
func (t *follower) endLine() { t.pending = t.last != 0 && t.last != '\n' }

func (t *follower) Close() error {
	if t.f == nil {
		return nil
	}
	return t.f.Close()
}
