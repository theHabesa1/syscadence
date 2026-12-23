package sink

import (
	"context"
	"fmt"
	"io"
	"os"
	"sync"

	"github.com/theHabesa1/syscadence/internal/verdict"
)

// lineSink writes one JSON object per line. It serves both the native format
// and OCSF.
type lineSink struct {
	name   string
	encode func(verdict.Verdict) any

	mu   sync.Mutex
	path string    // empty: write to out
	out  io.Writer // used when path is empty
	// torn is set after a write that stopped in the middle of a line. The next
	// write starts a new line, so that only the torn one is lost.
	torn bool
}

func nativeRecord(v verdict.Verdict) any { return v }
func ocsfRecord(v verdict.Verdict) any   { return OCSF(v) }

// newLineSink writes to the file at path, or to stdout when path is "" or "-".
// The file is opened once here so that a wrong path is reported at start-up and
// not with the first verdict.
func newLineSink(name, path string, encode func(verdict.Verdict) any) (*lineSink, error) {
	s := &lineSink{name: name, encode: encode, path: path, out: os.Stdout}
	if path == "-" {
		s.path = ""
	}
	if s.path != "" {
		f, err := openAppend(s.path)
		if err != nil {
			return nil, err
		}
		if err := f.Close(); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// openAppend creates the file for its owner only: verdicts describe weaknesses
// and hold command lines. An existing file keeps its mode, because an
// administrator may have opened it for a log shipper on purpose.
func openAppend(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
}

func (s *lineSink) Name() string { return s.name }

// Send appends the batch. The file is opened for each batch, so that rotation
// by renaming needs no signal to the sensor.
func (s *lineSink) Send(ctx context.Context, batch []verdict.Verdict) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	var (
		buf    []byte
		failed []ItemError
	)
	for i, v := range batch {
		line, err := marshal(s.encode(v))
		if err != nil {
			failed = append(failed, ItemError{i, unencodable(err)})
			continue
		}
		buf = append(append(buf, line...), '\n')
	}
	if len(buf) > 0 {
		if err := s.write(buf); err != nil {
			return fmt.Errorf("%s: %w", s.name, err)
		}
	}
	return partial(len(batch), failed)
}

func (s *lineSink) write(buf []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.out
	if s.path != "" {
		f, err := openAppend(s.path)
		if err != nil {
			return err
		}
		defer f.Close()
		out = f
	}
	if s.torn {
		buf = append([]byte{'\n'}, buf...)
	}
	n, err := out.Write(buf)
	if n > 0 {
		s.torn = buf[n-1] != '\n'
	}
	return err
}
