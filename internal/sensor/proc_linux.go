package sensor

import (
	"io"
	"os"
	"strconv"
	"time"
)

// procFS reads the host's /proc.
type procFS struct {
	users   map[uint32]string
	usersAt time.Time
}

func (p *procFS) openAny(pid uint32) procDir {
	// The Root keeps the directory open. When the process ends, the kernel
	// answers ESRCH and never shows a new process with the same PID.
	r, err := os.OpenRoot("/proc/" + strconv.FormatUint(uint64(pid), 10))
	if err != nil {
		return nil
	}
	return procRoot{r}
}

func (p *procFS) open(pid uint32, start uint64) procDir {
	d := p.openAny(pid)
	if d == nil {
		return nil
	}
	s, ok := parseStat(d.read("stat", 4096))
	if !ok || !(known{start: s.start}).is(start) {
		d.close()
		return nil
	}
	return d
}

func (p *procFS) pids() []uint32 {
	d, err := os.Open("/proc")
	if err != nil {
		return nil
	}
	defer d.Close()
	names, _ := d.Readdirnames(-1) // a partial list is still useful
	var pids []uint32
	for _, n := range names {
		if pid, err := strconv.ParseUint(n, 10, 32); err == nil {
			pids = append(pids, uint32(pid))
		}
	}
	return pids
}

// userName reads the host's own user list. The C library would ask LDAP and
// other services over the network for each unknown user.
func (p *procFS) userName(uid uint32) string {
	if now := time.Now(); now.Sub(p.usersAt) > 5*time.Minute {
		p.usersAt = now
		// Inside a container, PID 1 leads to the host's root directory.
		for _, name := range []string{"/proc/1/root/etc/passwd", "/etc/passwd"} {
			f, err := os.Open(name)
			if err != nil {
				continue
			}
			if b := readAll(f, 1<<20); len(b) > 0 {
				p.users = parsePasswd(b)
				break
			}
		}
	}
	return p.users[uid]
}

type procRoot struct{ r *os.Root }

func (d procRoot) read(name string, max int) []byte {
	f, err := d.r.Open(name)
	if err != nil {
		return nil
	}
	return readAll(f, max)
}

func (d procRoot) link(name string) string {
	s, err := d.r.Readlink(name)
	if err != nil {
		return ""
	}
	return s
}

func (d procRoot) close() { _ = d.r.Close() }

// readAll reads at most max bytes and closes the file. It returns nil on failure.
// Environments pass through here, so a buffer that is outgrown is cleared.
func readAll(f *os.File, max int) []byte {
	defer f.Close()
	b := make([]byte, 0, min(max, 4096))
	for len(b) < max {
		if len(b) == cap(b) {
			grown := make([]byte, len(b), min(max, 2*cap(b)))
			copy(grown, b)
			clear(b)
			b = grown
		}
		n, err := f.Read(b[len(b):cap(b)])
		b = b[:len(b)+n]
		if err == io.EOF {
			break
		}
		if err != nil {
			clear(b)
			return nil
		}
	}
	return b
}
