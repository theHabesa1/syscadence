// Package sensor is the Linux eBPF sensor. It loads the programs from bpf/,
// decodes their records and adds what only user space can see: the container,
// allow-listed environment markers and model API names.
//
// Decoding lives in files without a build tag, so it is tested on every
// platform. Run works on Linux (amd64 and arm64) only.
package sensor

import (
	"context"
	"errors"
	"net/netip"
	"time"

	"github.com/theHabesa1/syscadence/internal/catalog"
	"github.com/theHabesa1/syscadence/internal/event"
)

// Name is the value of event.Event.Sensor.
const Name = "ebpf"

// Errors that Run wraps.
var (
	// ErrUnsupported: this platform has no eBPF sensor.
	ErrUnsupported = errors.New("the eBPF sensor needs Linux on amd64 or arm64")
	// ErrNoObject: the binary was built without the compiled eBPF program.
	ErrNoObject = errors.New("this build does not contain the eBPF object")
)

// Options configures Run. The zero value is ready to use.
type Options struct {
	// Logf receives messages about the sensor itself. It may be nil.
	Logf func(format string, args ...any)
	// OnStats receives the counters every StatsInterval, from a goroutine of its
	// own, so it also works while emit blocks. The last call comes just before
	// Run returns. It may be nil.
	OnStats func(Stats)
	// StatsInterval defaults to 30 seconds.
	StatsInterval time.Duration
	// RingBufferBytes is the size of the kernel buffer. It is rounded up to a
	// power of two. The default is 8 MiB.
	RingBufferBytes int
	// Catalog defaults to catalog.Default().
	Catalog *catalog.Catalog
	// Host overrides what the sensor finds out about the machine. Empty fields
	// are filled in.
	Host event.Host
	// NoModelLookup turns off the periodic DNS lookups of model API names. The
	// lookups are made by this host and appear in its DNS logs.
	NoModelLookup bool
	// Resolver replaces the system resolver for model API names.
	Resolver Resolver
}

// Resolver is the part of net.Resolver that the sensor needs.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// Stats are counters since the start of Run.
type Stats struct {
	// Events were passed to emit.
	Events uint64
	// Dropped records were lost because the ring buffer was full. Anything above
	// zero means that the sensor has not seen everything.
	Dropped uint64
	// Skipped is how often the kernel did not run a program because one was
	// already running on that CPU. Those events are lost too. It stays zero on
	// kernels before 5.12, which do not count it.
	Skipped uint64
	// Unreadable paths could not be read when a file call started, because the
	// page that holds the name was not in memory.
	Unreadable uint64
	// Malformed records did not have the expected layout.
	Malformed uint64
	// Missing names what this kernel or environment cannot provide, for example
	// "sandbox (landlock)". It does not change after the start.
	Missing []string
}

func (o Options) withDefaults() Options {
	if o.Logf == nil {
		o.Logf = func(string, ...any) {}
	}
	if o.StatsInterval <= 0 {
		o.StatsInterval = 30 * time.Second
	}
	if o.Catalog == nil {
		o.Catalog = catalog.Default()
	}
	o.RingBufferBytes = ringSize(o.RingBufferBytes)
	return o
}

const (
	defaultRing = 8 << 20
	minRing     = 1 << 18 // a few pages even where pages are 64 KiB
	maxRing     = 1 << 28
)

// ringSize returns a size the kernel accepts: a power of two and a multiple of
// the page size.
func ringSize(want int) int {
	if want <= 0 {
		return defaultRing
	}
	size := minRing
	for size < want && size < maxRing {
		size <<= 1
	}
	return size
}
