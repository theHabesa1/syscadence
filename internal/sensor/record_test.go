package sensor

import (
	"encoding/binary"
	"math"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// raw builds records in the layout of bpf/records.h.
type raw []byte

func newRaw(kind recordKind, size int) raw {
	b := make(raw, size)
	b.u16(offVersion, recordVersion).u16(offKind, uint16(kind)).u32(offSize, uint32(size))
	b.u64(offTime, 5_000_000_000).u64(offStart, 4_000_000_000).u64(offParentStart, 1_000_000_000)
	b.u32(offPID, 4101).u32(offPPID, 4100).u32(offSID, 4101).u32(offUID, 1000).u32(offEUID, 1000)
	b.str(offComm, "sh")
	return b
}

func (b raw) u16(off int, v uint16) raw { binary.LittleEndian.PutUint16(b[off:], v); return b }
func (b raw) u32(off int, v uint32) raw { binary.LittleEndian.PutUint32(b[off:], v); return b }
func (b raw) u64(off int, v uint64) raw { binary.LittleEndian.PutUint64(b[off:], v); return b }
func (b raw) str(off int, s string) raw { copy(b[off:], s+"\x00"); return b }

func (b raw) proc(pid, ppid uint32, start, parentStart uint64) raw {
	return b.u32(offPID, pid).u32(offPPID, ppid).u64(offStart, start).u64(offParentStart, parentStart)
}

func pairRaw(kind recordKind, target uint32, value int32) raw {
	return newRaw(kind, pairSize).u32(offTarget, target).u32(offValue, uint32(value))
}

func pathRaw(kind recordKind, path string, flags, mode uint32) raw {
	b := newRaw(kind, offPath+len(path)+1)
	b.u32(offFlags, flags).u32(offMode, mode).u32(offPathLen, uint32(len(path)+1)).str(offPath, path)
	return b.u32(offDirFD, uint32(math.MaxUint32-99)) // AT_FDCWD
}

func execRaw(exe string, args ...string) raw {
	block := ""
	if len(args) > 0 {
		block = strings.Join(args, "\x00") + "\x00"
	}
	b := newRaw(recExec, offArgs+len(block))
	b.str(offExe, exe).u32(offArgsLen, uint32(len(block))).u32(offArgsTotal, uint32(len(block)))
	copy(b[offArgs:], block)
	return b
}

func (b raw) stdio(modes [3]uint16, rdevs [3]uint32) raw {
	for i := range 3 {
		b.u16(offStdioMode+2*i, modes[i]).u32(offStdioRdev+4*i, rdevs[i])
	}
	return b
}

func (b raw) namespaces(own, parent, nsPID uint32) raw {
	return b.u32(offPIDNS, own).u32(offParentPIDNS, parent).u32(offNSPID, nsPID)
}

// The C header is the other half of the contract. Its assertions pin the offsets
// for the compiler; this test ties them to the constants used here.
func TestLayoutMatchesHeader(t *testing.T) {
	src, err := os.ReadFile("../../bpf/records.h")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]int{}
	add := func(re string) {
		for _, m := range regexp.MustCompile(re).FindAllStringSubmatch(string(src), -1) {
			n, err := strconv.Atoi(m[len(m)-1])
			if err != nil {
				t.Fatal(err)
			}
			got[strings.Join(m[1:len(m)-1], ".")] = n
		}
	}
	add(`SC_OFFSET\((\w+), (\w+), (\d+)\);`)
	add(`sizeof\(struct (\w+)\) == (\d+)`)
	add(`#define (SC_\w+)\s+(\d+)`)
	add(`(SC_\w+)\s*= (\d+),`)

	want := map[string]int{
		"SC_VERSION": recordVersion, "SC_COMM_LEN": commLen, "SC_CGROUP_MAX": cgroupMax,
		"SC_EXE_MAX": exeMax, "SC_ARGS_MAX": argsMax, "SC_PATH_MAX": pathMax,

		"SC_FORK": int(recFork), "SC_EXEC": int(recExec), "SC_EXIT": int(recExit), "SC_CONNECT": int(recConnect),
		"SC_OOM_ADJ": int(recOOMAdj), "SC_SIGNAL": int(recSignal), "SC_OPEN": int(recOpen), "SC_CHMOD": int(recChmod),
		"SC_UNLINK": int(recUnlink), "SC_LANDLOCK": int(recLandlock), "SC_SWEEP": int(recSweep),

		"SC_SWEEP_ENVIRON": slices.Index(sweepFiles[:], "environ"), "SC_SWEEP_CMDLINE": slices.Index(sweepFiles[:], "cmdline"),
		"SC_SWEEP_STATUS": slices.Index(sweepFiles[:], "status"), "SC_SWEEP_OOM_SCORE_ADJ": slices.Index(sweepFiles[:], "oom_score_adj"),

		"sc_header": headerSize, "sc_header.size": offSize, "sc_header.time_ns": offTime, "sc_header.start_ns": offStart,
		"sc_header.parent_start_ns": offParentStart, "sc_header.cgroup_id": offCgroupID, "sc_header.pid": offPID,
		"sc_header.ppid": offPPID, "sc_header.sid": offSID, "sc_header.uid": offUID, "sc_header.euid": offEUID,
		"sc_header.oom_score_adj": offOOMAdj, "sc_header.tty": offTTY, "sc_header.comm": offComm,

		"sc_pair": pairSize, "sc_pair.target": offTarget, "sc_pair.value": offValue,
		"sc_connect": connectSize, "sc_connect.addr": offAddr, "sc_connect.family": offFamily, "sc_connect.port_be": offPort,

		"sc_path": offPath, "sc_path.flags": offFlags, "sc_path.mode": offMode, "sc_path.dirfd": offDirFD,
		"sc_path.path_len": offPathLen, "sc_path.path": offPath,

		"sc_exec": offArgs, "sc_exec.pid_ns": offPIDNS, "sc_exec.parent_pid_ns": offParentPIDNS, "sc_exec.ns_pid": offNSPID,
		"sc_exec.args_len": offArgsLen, "sc_exec.args_total": offArgsTotal, "sc_exec.stdio_rdev": offStdioRdev,
		"sc_exec.stdio_mode": offStdioMode, "sc_exec.cgroup": offCgroup, "sc_exec.exe": offExe, "sc_exec.args": offArgs,
	}
	for name, n := range want {
		if g, ok := got[name]; !ok || g != n {
			t.Errorf("%s: header has %d (found: %v), Go has %d", name, g, ok, n)
		}
	}
	for name := range got {
		if _, ok := want[name]; !ok {
			t.Errorf("%s is in the header but not checked here", name)
		}
	}
}

func TestParseRecordRejectsBadLayout(t *testing.T) {
	good := execRaw("/bin/sh", "sh", "-c", "id")
	if _, err := parseRecord(good); err != nil {
		t.Fatalf("valid record: %v", err)
	}
	cases := map[string][]byte{
		"empty":                    nil,
		"short header":             make([]byte, headerSize-1),
		"zero":                     make([]byte, headerSize),
		"other version":            newRaw(recFork, headerSize).u16(offVersion, 2),
		"unknown kind":             newRaw(99, headerSize),
		"size too large":           newRaw(recFork, headerSize).u32(offSize, headerSize+1),
		"size too small":           newRaw(recFork, headerSize).u32(offSize, 0),
		"exit without value":       newRaw(recExit, headerSize),
		"connect cut off":          newRaw(recConnect, connectSize-1),
		"unknown family":           newRaw(recConnect, connectSize).u16(offFamily, 1),
		"path header cut off":      newRaw(recOpen, offPath-1),
		"path longer than record":  newRaw(recOpen, offPath+4).u32(offPathLen, 5),
		"path length overflow":     newRaw(recOpen, offPath+4).u32(offPathLen, math.MaxUint32),
		"path over the limit":      newRaw(recOpen, offPath+pathMax+8).u32(offPathLen, pathMax+1),
		"exec cut off":             newRaw(recExec, offArgs-1),
		"arguments past the end":   newRaw(recExec, offArgs+4).u32(offArgsLen, 5),
		"arguments over the limit": newRaw(recExec, offArgs+argsMax+8).u32(offArgsLen, argsMax+1),
	}
	for name, b := range cases {
		if _, err := parseRecord(b); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestSplitArgs(t *testing.T) {
	for in, want := range map[string][]string{
		"":                       nil,
		"\x00":                   nil,
		"sh\x00-c\x00id -u\x00":  {"sh", "-c", "id -u"},
		"a\x00\x00b\x00":         {"a", "", "b"},
		"a\x00\x00":              {"a", ""},
		"no terminator":          {"no terminator"},
		"cut\x00in the middle o": {"cut", "in the middle o"},
	} {
		if got := splitArgs([]byte(in)); !slices.Equal(got, want) {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}

func TestStdioKind(t *testing.T) {
	dev := func(major, minor uint32) uint32 { return major<<20 | minor }
	for _, c := range []struct {
		name string
		mode uint16
		rdev uint32
		want string
	}{
		{"pipe", modeFIFO | 0o600, 0, "pipe"},
		{"socket", modeSocket | 0o777, 0, "socket"},
		{"pseudo-terminal", modeChar | 0o620, dev(136, 3), "tty"},
		{"high pseudo-terminal", modeChar | 0o620, dev(143, 255), "tty"},
		{"serial console", modeChar | 0o620, dev(4, 64), "tty"},
		{"null", modeChar | 0o666, dev(1, 3), "null"},
		{"zero is not null", modeChar | 0o666, dev(1, 5), ""},
		{"random is not null", modeChar | 0o666, dev(1, 9), ""},
		{"file", modeFile | 0o644, 0, "file"},
		{"closed", 0, 0, ""},
		{"no file type", 0o600, 0, ""},
	} {
		if got := stdioKind(c.mode, c.rdev); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

func FuzzDecode(f *testing.F) {
	f.Add([]byte(newRaw(recFork, headerSize)))
	f.Add([]byte(pairRaw(recExit, 0, 0x100)))
	f.Add([]byte(pairRaw(recSweep, 4, 64)))
	f.Add([]byte(pairRaw(recSweep, 4000000000, -1)))
	f.Add([]byte(pairRaw(recOOMAdj, 4101, -1000)))
	f.Add([]byte(newRaw(recConnect, connectSize).u16(offFamily, familyIPv6)))
	f.Add([]byte(pathRaw(recOpen, "../../etc/shadow", 0, 0)))
	f.Add([]byte(execRaw("./x", "", "\xff", "a b")))
	f.Fuzz(func(t *testing.T, b []byte) {
		d := testDecoder(nil)
		ev, ok, err := d.decode(b)
		if ok && err != nil {
			t.Fatal("an event together with an error")
		}
		if ok {
			if err := ev.Validate(); err != nil {
				t.Fatalf("invalid event: %v", err)
			}
		}
	})
}
