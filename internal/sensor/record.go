package sensor

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
)

// This file mirrors bpf/records.h. TestLayoutMatchesHeader compares the two, so
// a change on one side only fails the tests.

const recordVersion = 1

type recordKind uint16

const (
	recFork     recordKind = 1
	recExec     recordKind = 2
	recExit     recordKind = 3
	recConnect  recordKind = 4
	recOOMAdj   recordKind = 5
	recSignal   recordKind = 6
	recOpen     recordKind = 7
	recChmod    recordKind = 8
	recUnlink   recordKind = 9
	recLandlock recordKind = 10
	recSweep    recordKind = 11
)

// Offsets of the fields, in bytes.
const (
	offVersion     = 0
	offKind        = 2
	offSize        = 4
	offTime        = 8
	offStart       = 16
	offParentStart = 24
	offCgroupID    = 32
	offPID         = 40
	offPPID        = 44
	offSID         = 48
	offUID         = 52
	offEUID        = 56
	offOOMAdj      = 60
	offTTY         = 62
	offComm        = 64
	headerSize     = 80

	offTarget = 80
	offValue  = 84
	pairSize  = 88

	offAddr     = 80
	offFamily   = 96
	offPort     = 98
	connectSize = 104

	offFlags   = 80
	offMode    = 84
	offDirFD   = 88
	offPathLen = 92
	offPath    = 96

	offPIDNS       = 80
	offParentPIDNS = 84
	offNSPID       = 88
	offArgsLen     = 92
	offArgsTotal   = 96
	offStdioRdev   = 100
	offStdioMode   = 112
	offCgroup      = 120
	offExe         = 248
	offArgs        = 504

	commLen   = 16
	cgroupMax = 128
	exeMax    = 256
	argsMax   = 8192
	pathMax   = 512
)

const (
	familyIPv4 = 2
	familyIPv6 = 10
)

// header is the acting process: the child in a fork record.
type header struct {
	kind        recordKind
	time        uint64 // boot clock, nanoseconds
	start       uint64
	parentStart uint64
	cgroupID    uint64
	pid, ppid   uint32
	sid         uint32
	uid, euid   uint32
	oomAdj      int16
	tty         bool
	comm        string
}

// record is one decoded ring buffer record. Only the fields of its kind are set.
type record struct {
	header

	target uint32
	value  int32

	dst netip.AddrPort

	flags, mode uint32
	dirFD       int32
	path        string

	exec *execRecord
}

type execRecord struct {
	pidNS, parentPIDNS, nsPID uint32
	stdioMode                 [3]uint16
	stdioRdev                 [3]uint32
	cgroup                    string
	exe                       string
	exeCut                    bool
	args                      []byte // valid until the next record is read
	argsTotal                 uint32
}

var errShort = errors.New("record is shorter than its kind needs")

// parseRecord checks the layout and copies out everything except execRecord.args.
func parseRecord(b []byte) (record, error) {
	var r record
	if len(b) < headerSize {
		return r, errShort
	}
	le := binary.LittleEndian
	if v := le.Uint16(b[offVersion:]); v != recordVersion {
		return r, fmt.Errorf("record version %d, want %d: the BPF object and the program are from different builds", v, recordVersion)
	}
	if n := le.Uint32(b[offSize:]); uint64(n) != uint64(len(b)) {
		return r, fmt.Errorf("record says it has %d bytes, got %d", n, len(b))
	}
	r.header = header{
		kind:        recordKind(le.Uint16(b[offKind:])),
		time:        le.Uint64(b[offTime:]),
		start:       le.Uint64(b[offStart:]),
		parentStart: le.Uint64(b[offParentStart:]),
		cgroupID:    le.Uint64(b[offCgroupID:]),
		pid:         le.Uint32(b[offPID:]),
		ppid:        le.Uint32(b[offPPID:]),
		sid:         le.Uint32(b[offSID:]),
		uid:         le.Uint32(b[offUID:]),
		euid:        le.Uint32(b[offEUID:]),
		oomAdj:      int16(le.Uint16(b[offOOMAdj:])),
		tty:         b[offTTY] != 0,
		comm:        cString(b[offComm : offComm+commLen]),
	}
	switch r.kind {
	case recFork:
		return r, nil
	case recExit, recOOMAdj, recSignal, recLandlock, recSweep:
		if len(b) < pairSize {
			return r, errShort
		}
		r.target = le.Uint32(b[offTarget:])
		r.value = int32(le.Uint32(b[offValue:]))
		return r, nil
	case recConnect:
		return r, r.parseConnect(b)
	case recOpen, recChmod, recUnlink:
		return r, r.parsePath(b)
	case recExec:
		return r, r.parseExec(b)
	}
	return r, fmt.Errorf("unknown record kind %d", r.kind)
}

func (r *record) parseConnect(b []byte) error {
	if len(b) < connectSize {
		return errShort
	}
	var addr netip.Addr
	switch f := binary.LittleEndian.Uint16(b[offFamily:]); f {
	case familyIPv4:
		addr = netip.AddrFrom4([4]byte(b[offAddr : offAddr+4]))
	case familyIPv6:
		// A dual-stack socket reports IPv4 peers as ::ffff:a.b.c.d.
		addr = netip.AddrFrom16([16]byte(b[offAddr : offAddr+16])).Unmap()
	default:
		return fmt.Errorf("unknown address family %d", f)
	}
	r.dst = netip.AddrPortFrom(addr, binary.BigEndian.Uint16(b[offPort:]))
	return nil
}

func (r *record) parsePath(b []byte) error {
	if len(b) < offPath {
		return errShort
	}
	le := binary.LittleEndian
	n := le.Uint32(b[offPathLen:])
	if n > pathMax || uint64(n) > uint64(len(b)-offPath) {
		return fmt.Errorf("path length %d does not fit the record", n)
	}
	r.flags, r.mode = le.Uint32(b[offFlags:]), le.Uint32(b[offMode:])
	r.dirFD = int32(le.Uint32(b[offDirFD:]))
	r.path = cString(b[offPath : offPath+int(n)])
	return nil
}

func (r *record) parseExec(b []byte) error {
	if len(b) < offArgs {
		return errShort
	}
	le := binary.LittleEndian
	n := le.Uint32(b[offArgsLen:])
	if n > argsMax || uint64(n) > uint64(len(b)-offArgs) {
		return fmt.Errorf("argument length %d does not fit the record", n)
	}
	x := &execRecord{
		pidNS:       le.Uint32(b[offPIDNS:]),
		parentPIDNS: le.Uint32(b[offParentPIDNS:]),
		nsPID:       le.Uint32(b[offNSPID:]),
		argsTotal:   le.Uint32(b[offArgsTotal:]),
		cgroup:      cString(b[offCgroup : offCgroup+cgroupMax]),
		exe:         cString(b[offExe : offExe+exeMax]),
		args:        b[offArgs : offArgs+int(n)],
	}
	x.exeCut = len(x.exe) == exeMax-1
	for i := range 3 {
		x.stdioMode[i] = le.Uint16(b[offStdioMode+2*i:])
		x.stdioRdev[i] = le.Uint32(b[offStdioRdev+4*i:])
	}
	r.exec = x
	return nil
}

// cString copies b up to the first NUL.
func cString(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}

// splitArgs splits a NUL-separated argument block. A single trailing NUL ends
// the last argument; more of them are empty arguments.
func splitArgs(b []byte) []string {
	b = bytes.TrimSuffix(b, []byte{0})
	if len(b) == 0 {
		return nil
	}
	parts := bytes.Split(b, []byte{0})
	argv := make([]string, len(parts))
	for i, p := range parts {
		argv[i] = string(p)
	}
	return argv
}

const (
	modeType   = 0o170000
	modeSocket = 0o140000
	modeLink   = 0o120000
	modeFile   = 0o100000
	modeBlock  = 0o060000
	modeDir    = 0o040000
	modeChar   = 0o020000
	modeFIFO   = 0o010000
)

// stdioKind names what a standard stream points at. rdev is the kernel's own
// device number: twelve bits of major, twenty of minor.
func stdioKind(mode uint16, rdev uint32) string {
	switch mode & modeType {
	case modeFIFO:
		return "pipe"
	case modeSocket:
		return "socket"
	case modeFile, modeDir, modeBlock:
		return "file"
	case modeChar:
		major, minor := rdev>>20, rdev&0xfffff
		if major == 1 && minor == 3 {
			return "null"
		}
		if isTTYMajor(major) {
			return "tty"
		}
	}
	return "" // closed, unreadable or a device that says nothing
}

// isTTYMajor knows the terminal devices listed in the kernel's
// Documentation/admin-guide/devices.txt: virtual consoles and serial ports (4),
// /dev/tty and /dev/console (5), Unix 98 pseudo-terminals (136 to 143), USB
// modems and serial adapters (166, 188), the ports of small ARM boards (204) and
// hypervisor consoles (229).
func isTTYMajor(major uint32) bool {
	switch major {
	case 4, 5, 166, 188, 204, 229:
		return true
	}
	return major >= 136 && major <= 143
}
