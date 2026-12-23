//go:build linux && (amd64 || arm64)

package sensor

import (
	"bytes"
	"context"
	"embed"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"

	"github.com/theHabesa1/syscadence/internal/event"
)

// The directory always holds a README, so the module builds without clang. Run
// reports a missing object.
//
//go:embed objects
var objects embed.FS

// hook is one program of bpf/syscadence.bpf.c.
type hook struct {
	program  string
	syscall  string // for system-call tracepoints: the part after sys_enter_
	provides string // what is missing when it does not attach
	required bool
	amd64    bool // the system call exists on amd64 only
}

var hooks = []hook{
	{program: "on_fork", provides: "fork", required: true},
	{program: "on_exec", provides: "exec", required: true},
	{program: "on_exit", provides: "exit", required: true},
	{program: "on_connect", provides: "connect"},
	{program: "on_oom_adj", provides: "oom_adj"},
	{program: "on_signal", provides: "signal"},
	{program: "on_landlock", syscall: "landlock_restrict_self", provides: "sandbox (landlock)"},
	{program: "on_openat", syscall: "openat", provides: "open and sweep (openat)"},
	{program: "on_openat2", syscall: "openat2", provides: "open (openat2)"},
	{program: "on_open", syscall: "open", provides: "open (open)", amd64: true},
	{program: "on_fchmodat", syscall: "fchmodat", provides: "chmod (fchmodat)"},
	{program: "on_fchmodat2", syscall: "fchmodat2", provides: "chmod (fchmodat2, Linux 6.6)"},
	{program: "on_chmod", syscall: "chmod", provides: "chmod (chmod)", amd64: true},
	{program: "on_unlinkat", syscall: "unlinkat", provides: "unlink (unlinkat)"},
	{program: "on_unlink", syscall: "unlink", provides: "unlink (unlink)", amd64: true},
}

// Run loads the sensor and calls emit for every event until ctx ends. It first
// describes the processes that already run, as exec events with their true start
// time. It returns nil when ctx ends.
//
// emit is called from one goroutine and may block. The kernel buffer fills up
// meanwhile, and records that do not fit are counted in Stats.Dropped.
//
// Run needs root, or CAP_BPF and CAP_PERFMON to load the programs, CAP_SYS_PTRACE
// and CAP_DAC_READ_SEARCH to describe processes of other users, and tracefs for
// the system-call hooks. It has to run in the host's PID namespace.
func Run(ctx context.Context, opts Options, emit func(event.Event)) error {
	if emit == nil {
		return errors.New("sensor: emit is nil")
	}
	o := opts.withDefaults()

	offset, ok := newBootClock(bootOffset)
	if !ok {
		return errors.New("sensor: cannot read the boot clock")
	}
	k, err := load(o)
	if err != nil {
		return fmt.Errorf("sensor: %w", err)
	}
	defer k.close()

	var procs procSource
	if inHostPIDNamespace() {
		procs = &procFS{}
	} else {
		// PIDs in the records are the host's. Looking them up in another
		// namespace would describe the wrong processes.
		k.miss("process details from /proc", errors.New("the sensor is not in the host's PID namespace"))
	}

	var background sync.WaitGroup
	var c counters
	ctx, cancel := context.WithCancel(ctx)
	defer func() {
		cancel()
		background.Wait()
		if o.OnStats != nil {
			o.OnStats(k.stats(&c))
		}
	}()

	var model func(netip.Addr) string
	if !o.NoModelLookup {
		r := o.Resolver
		if r == nil {
			r = net.DefaultResolver
		}
		index := newModelIndex(r, o.Catalog.LLMDomains)
		model = index.lookup
		background.Go(func() { index.run(ctx) })
	}

	if o.OnStats != nil {
		background.Go(func() { report(ctx, o, k, &c) })
	}

	d := newDecoder(o.Catalog, hostInfo(o.Host), offset, procs, model)
	now, _ := bootTime()
	for _, ev := range d.snapshot(k.since, now) {
		if ctx.Err() != nil {
			return nil
		}
		emit(ev)
		c.events.Add(1)
	}
	return read(ctx, o, k.maps["events"], d, &c, emit)
}

type counters struct{ events, malformed atomic.Uint64 }

// read passes records from the ring buffer to emit until ctx ends.
func read(ctx context.Context, o Options, events *ebpf.Map, d *decoder, c *counters, emit func(event.Event)) error {
	rd, err := ringbuf.NewReader(events)
	if err != nil {
		return fmt.Errorf("sensor: ring buffer: %w", err)
	}
	defer rd.Close()
	stop := context.AfterFunc(ctx, func() { _ = rd.Close() })
	defer stop()

	var rec ringbuf.Record
	for {
		if err := rd.ReadInto(&rec); err != nil {
			if ctx.Err() != nil || errors.Is(err, ringbuf.ErrClosed) {
				return nil
			}
			return fmt.Errorf("sensor: ring buffer: %w", err)
		}
		if ctx.Err() != nil {
			return nil
		}
		ev, ok, err := d.decode(rec.RawSample)
		if err != nil {
			// One line is enough: a layout error repeats with every record.
			if c.malformed.Add(1) == 1 {
				o.Logf("sensor: malformed record: %v", err)
			}
			continue
		}
		if ok {
			emit(ev)
			c.events.Add(1)
		}
	}
}

// report calls OnStats regularly until ctx ends.
func report(ctx context.Context, o Options, k *kernel, c *counters) {
	t := time.NewTicker(o.StatsInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			o.OnStats(k.stats(c))
		}
	}
}

func (k *kernel) stats(c *counters) Stats {
	dropped, unreadable := k.counts()
	return Stats{
		Events: c.events.Load(), Malformed: c.malformed.Load(),
		Dropped: dropped, Unreadable: unreadable, Skipped: k.skipped(),
		Missing: append([]string(nil), k.missing...),
	}
}

// kernel holds everything that lives in the kernel while the sensor runs.
type kernel struct {
	maps     map[string]*ebpf.Map
	programs []*ebpf.Program
	links    []link.Link
	events   []*os.File // see everyCPU
	missing  []string
	since    uint64 // boot time from which on every fork has a record
	logf     func(string, ...any)
}

func (k *kernel) miss(what string, err error) {
	k.missing = append(k.missing, what)
	k.logf("sensor: not available: %s: %v", what, err)
}

func (k *kernel) close() {
	for _, f := range k.events {
		_ = f.Close()
	}
	for _, l := range k.links {
		_ = l.Close()
	}
	for _, p := range k.programs {
		_ = p.Close()
	}
	for _, m := range k.maps {
		_ = m.Close()
	}
}

// load creates the maps, then loads and attaches each program. Programs are
// loaded one at a time, so that one that this kernel rejects does not take the
// others down with it.
func load(o Options) (_ *kernel, err error) {
	spec, err := loadSpec()
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat("/sys/kernel/btf/vmlinux"); err != nil {
		return nil, errors.New("this kernel has no BTF (/sys/kernel/btf/vmlinux): Linux 5.8 or later with CONFIG_DEBUG_INFO_BTF is needed")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("raising the locked-memory limit: %w", err)
	}
	if err := configure(spec, o); err != nil {
		return nil, err
	}

	k := &kernel{logf: o.Logf}
	defer func() {
		if err != nil {
			k.close()
		}
	}()
	programs := spec.Programs
	spec.Programs = nil
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		return nil, explain(err)
	}
	k.maps = coll.Maps
	for hash, flags := range watchTable() {
		if err := k.maps["watched"].Put(hash, flags); err != nil {
			return nil, fmt.Errorf("filling the watch list: %w", err)
		}
	}

	cache := btf.NewCache() // the kernel's type information is large; read it once
	for _, h := range hooks {
		if h.amd64 && runtime.GOARCH != "amd64" {
			continue
		}
		if err := k.attach(spec, programs[h.program], h, cache); err != nil {
			if h.required {
				return nil, fmt.Errorf("hook %s: %w", h.provides, explain(err))
			}
			k.miss(h.provides, err)
		}
		if h.program == "on_fork" {
			k.since, _ = bootTime()
		}
	}
	return k, nil
}

func (k *kernel) attach(spec *ebpf.CollectionSpec, p *ebpf.ProgramSpec, h hook, cache *btf.Cache) error {
	if p == nil {
		return fmt.Errorf("program %s is not in the eBPF object", h.program)
	}
	one := spec.Copy()
	one.Programs = map[string]*ebpf.ProgramSpec{h.program: p}
	coll, err := ebpf.NewCollectionWithOptions(one, ebpf.CollectionOptions{MapReplacements: k.maps, Cache: cache})
	if err != nil {
		return err
	}
	defer coll.Close()
	prog := coll.DetachProgram(h.program)
	var l link.Link
	if h.syscall != "" {
		l, err = link.Tracepoint("syscalls", "sys_enter_"+h.syscall, prog, nil)
	} else {
		l, err = link.AttachTracing(link.TracingOptions{Program: prog})
	}
	if err != nil {
		_ = prog.Close()
		return fmt.Errorf("attaching: %w", err)
	}
	k.programs = append(k.programs, prog)
	k.links = append(k.links, l)
	if h.syscall != "" && needsEveryCPU() {
		events, err := everyCPU(h.syscall)
		if err != nil {
			k.miss(h.provides+" on all but the first CPU", err)
		}
		k.events = append(k.events, events...)
	}
	return nil
}

// counts adds up the per-CPU counters.
func (k *kernel) counts() (dropped, unreadable uint64) {
	sum := func(key uint32) (n uint64) {
		var perCPU []uint64
		if k.maps["counters"].Lookup(key, &perCPU) == nil {
			for _, v := range perCPU {
				n += v
			}
		}
		return n
	}
	return sum(0), sum(1) // COUNT_DROPPED, COUNT_UNREADABLE
}

func (k *kernel) skipped() (n uint64) {
	for _, p := range k.programs {
		if s, err := p.Stats(); err == nil {
			n += s.RecursionMisses
		}
	}
	return n
}

// loadSpec parses the embedded object for this architecture.
func loadSpec() (*ebpf.CollectionSpec, error) {
	name := "objects/syscadence." + runtime.GOARCH + ".o"
	b, err := objects.ReadFile(name)
	if err != nil || len(b) == 0 {
		return nil, fmt.Errorf("%w for %s: run \"make -C bpf\" (needs clang) and build again, or see internal/sensor/objects/README.md", ErrNoObject, runtime.GOARCH)
	}
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(b))
	if err != nil {
		return nil, fmt.Errorf("reading the embedded %s: %w", name, err)
	}
	for _, m := range []string{"events", "counters", "watched"} {
		if spec.Maps[m] == nil {
			return nil, fmt.Errorf("the embedded %s has no map %q", name, m)
		}
	}
	return spec, nil
}

func configure(spec *ebpf.CollectionSpec, o Options) error {
	spec.Maps["events"].MaxEntries = uint32(o.RingBufferBytes)
	v := spec.Variables["self_tgid"]
	if v == nil {
		return errors.New("the eBPF object has no variable self_tgid")
	}
	if err := v.Set(uint32(os.Getpid())); err != nil {
		return fmt.Errorf("setting self_tgid: %w", err)
	}
	return nil
}

// explain adds what to do about the most common failure.
func explain(err error) error {
	if errors.Is(err, os.ErrPermission) {
		return fmt.Errorf("%w (run as root or with CAP_BPF and CAP_PERFMON)", err)
	}
	return err
}

// hostInfo fills in what the caller left empty.
func hostInfo(h event.Host) event.Host {
	if h.Name == "" {
		h.Name, _ = os.Hostname()
	}
	if h.ID == "" {
		if b, err := os.ReadFile("/etc/machine-id"); err == nil {
			h.ID = strings.TrimSpace(string(b))
		}
	}
	if h.OS == "" {
		h.OS = "linux"
	}
	return h
}

// inHostPIDNamespace compares with the fixed inode number of the initial PID
// namespace (PROC_PID_INIT_INO in the kernel).
func inHostPIDNamespace() bool {
	l, err := os.Readlink("/proc/self/ns/pid")
	return err == nil && l == "pid:[4026531836]"
}

// bootTime reads CLOCK_BOOTTIME, the clock of the records. The standard library
// has no function for it.
func bootTime() (uint64, bool) {
	const clockBoottime = 7
	var ts syscall.Timespec
	if _, _, errno := syscall.RawSyscall(syscall.SYS_CLOCK_GETTIME, clockBoottime, uintptr(unsafe.Pointer(&ts)), 0); errno != 0 {
		return 0, false
	}
	return uint64(ts.Nano()), true
}

// bootOffset is the wall-clock time at which the machine started.
func bootOffset() (time.Duration, bool) {
	boot, ok := bootTime()
	return time.Duration(time.Now().UnixNano() - int64(boot)), ok
}
