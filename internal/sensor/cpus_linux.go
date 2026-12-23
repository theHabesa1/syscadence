package sensor

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

// everyCPU makes a system call hook work on all CPUs of a 7.x kernel.
//
// A tracepoint program is attached through a perf event, which is opened on
// CPU 0. Kernels up to 6.18 then run the program on every CPU. Ubuntu's 7.0
// kernel was seen to run it on CPU 0 only, without counting the calls that it
// skipped. An open event on each of the other CPUs brings the program back
// there. These events have no buffer and no program of their own, and the
// program returns 0, which makes the kernel discard the call for them.
//
// The files have to stay open as long as the hook is in use. A CPU that comes
// online later is not covered.
func everyCPU(syscall string) (events []*os.File, err error) {
	defer func() {
		if err != nil {
			for _, f := range events {
				_ = f.Close()
			}
			events = nil
		}
	}()
	var id uint64
	for _, root := range []string{"/sys/kernel/tracing", "/sys/kernel/debug/tracing"} {
		var b []byte
		if b, err = os.ReadFile(root + "/events/syscalls/sys_enter_" + syscall + "/id"); err == nil {
			id, err = strconv.ParseUint(string(bytes.TrimSpace(b)), 10, 64)
			break
		}
	}
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile("/sys/devices/system/cpu/online")
	if err != nil {
		return nil, err
	}
	cpus, err := parseCPUs(strings.TrimSpace(string(b)))
	if err != nil {
		return nil, err
	}
	for _, cpu := range cpus {
		if cpu == 0 {
			continue // the hook itself is open there
		}
		attr := unix.PerfEventAttr{Type: unix.PERF_TYPE_TRACEPOINT, Config: id, Sample: 1, Sample_type: unix.PERF_SAMPLE_RAW}
		attr.Size = uint32(unsafe.Sizeof(attr))
		fd, err := unix.PerfEventOpen(&attr, -1, cpu, -1, unix.PERF_FLAG_FD_CLOEXEC)
		if err != nil {
			return events, fmt.Errorf("CPU %d: %w", cpu, err)
		}
		events = append(events, os.NewFile(uintptr(fd), "perf-event"))
	}
	return events, nil
}

// needsEveryCPU tells whether this kernel may run a hook on one CPU only.
func needsEveryCPU() bool {
	var u unix.Utsname
	if unix.Uname(&u) != nil {
		return false
	}
	major, _, _ := strings.Cut(unix.ByteSliceToString(u.Release[:]), ".")
	n, err := strconv.Atoi(major)
	return err == nil && n >= 7
}

// parseCPUs reads a list such as "0-3,6".
func parseCPUs(list string) (cpus []int, err error) {
	for part := range strings.SplitSeq(list, ",") {
		from, to, isRange := strings.Cut(part, "-")
		if !isRange {
			to = from
		}
		a, err1 := strconv.Atoi(from)
		b, err2 := strconv.Atoi(to)
		if err := errors.Join(err1, err2); err != nil || a < 0 || b < a || b > 1<<16 {
			return nil, fmt.Errorf("CPU list %q is not valid", list)
		}
		for ; a <= b; a++ {
			cpus = append(cpus, a)
		}
	}
	return cpus, nil
}
