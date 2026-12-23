package sink

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
)

// errSpillFull is returned when the spill file has reached its limit.
var errSpillFull = errors.New("the spill file is full")

// spill is a first-in first-out list of lines in a file. Reading does not
// remove anything: the position moves on once the lines were delivered. The
// position is not stored, so after a crash lines can be sent a second time, but
// none are lost.
//
// The file is opened for each operation. Verdicts are rare, and a closed file
// can be renamed on every system. A spill is not safe for concurrent use.
type spill struct {
	path  string
	limit int64 // bytes

	pos   int64 // start of the first line that was not delivered
	size  int64
	lines int // lines from pos to the end
}

// openSpill takes over what an earlier run left behind.
func openSpill(path string, limit int64) (*spill, error) {
	s := &spill{path: path, limit: limit}
	// Lstat, not Stat: in a directory that others can write to, a symbolic link
	// could lead our verdicts, or our truncation, to another file.
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return nil, err
		}
		return s, f.Close()
	}
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if err := os.Chmod(path, 0o600); err != nil {
		return nil, err
	}
	return s, s.scan(f)
}

// scan counts the lines and completes the last one, which a crash may have cut
// off.
func (s *spill) scan(f *os.File) error {
	r := bufio.NewReaderSize(f, 64<<10)
	last := byte('\n')
	for {
		part, err := r.ReadSlice('\n')
		if len(part) > 0 {
			s.size += int64(len(part))
			last = part[len(part)-1]
			if last == '\n' {
				s.lines++
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil && err != bufio.ErrBufferFull {
			return err
		}
	}
	if last != '\n' {
		if _, err := f.WriteAt([]byte{'\n'}, s.size); err != nil {
			return err
		}
		s.size++
		s.lines++
	}
	return nil
}

// append adds lines at the end. It adds all of them or none.
func (s *spill) append(lines [][]byte) error {
	var buf []byte
	for _, l := range lines {
		buf = append(append(buf, l...), '\n')
	}
	if s.size+int64(len(buf)) > s.limit && s.pos > 0 {
		if err := s.compact(); err != nil {
			return err
		}
	}
	if s.size+int64(len(buf)) > s.limit {
		return errSpillFull
	}
	f, err := os.OpenFile(s.path, os.O_WRONLY|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	// WriteAt, so that a failed write is overwritten by the next one.
	_, err = f.WriteAt(buf, s.size)
	if err == nil {
		err = f.Sync()
	}
	if err != nil {
		err = errors.Join(err, f.Truncate(s.size))
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	s.size += int64(len(buf))
	s.lines += len(lines)
	return nil
}

// peek reads up to n lines from the start of the list, and stops after about
// maxBytes. length is what they take in the file, to be given to advance. Lines
// longer than maxLine are returned as nil: they cannot be ours.
func (s *spill) peek(n, maxLine, maxBytes int) (lines [][]byte, length int64, err error) {
	if s.lines == 0 || n <= 0 {
		return nil, 0, nil
	}
	f, err := os.Open(s.path)
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()
	r := bufio.NewReaderSize(io.NewSectionReader(f, s.pos, s.size-s.pos), 64<<10)
	for total := 0; len(lines) < n && len(lines) < s.lines && total < maxBytes; {
		var line []byte
		for long := false; ; {
			part, err := r.ReadSlice('\n')
			length += int64(len(part))
			if long = long || len(line)+len(part) > maxLine+1; long {
				line = nil
			} else {
				line = append(line, part...)
			}
			if err == bufio.ErrBufferFull {
				continue
			}
			if err != nil {
				return nil, 0, fmt.Errorf("read the spill file: %w", err)
			}
			break
		}
		if len(line) > 0 {
			line = line[:len(line)-1]
		}
		lines = append(lines, line)
		total += len(line)
	}
	return lines, length, nil
}

// advance removes the first n lines, which are length bytes long. The length is
// relative, because the file may have been compacted since peek. An empty list
// frees the disk.
func (s *spill) advance(n int, length int64) error {
	s.pos += length
	s.lines -= n
	if s.lines > 0 {
		return nil
	}
	return s.reset()
}

// reset empties the file. If that fails, the old lines stay behind the current
// position, and the next ones are added after them.
func (s *spill) reset() error {
	s.lines, s.pos = 0, s.size
	if err := os.Truncate(s.path, 0); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	s.pos, s.size = 0, 0
	return nil
}

// compact rewrites the file without the delivered lines.
func (s *spill) compact() (err error) {
	if s.pos == 0 {
		return nil
	}
	tmp := s.path + ".tmp"
	if err := os.Remove(tmp); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := s.copyRest(tmp); err != nil {
		return errors.Join(err, os.Remove(tmp))
	}
	if err := os.Rename(tmp, s.path); err != nil {
		return err
	}
	s.size -= s.pos
	s.pos = 0
	return nil
}

func (s *spill) copyRest(tmp string) error {
	in, err := os.Open(s.path)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, io.NewSectionReader(in, s.pos, s.size-s.pos))
	if err == nil {
		err = out.Sync()
	}
	return errors.Join(err, out.Close())
}
