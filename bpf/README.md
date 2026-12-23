# Kernel programs

`syscadence.bpf.c` is the kernel half of the `ebpf` source. The other half is
`internal/sensor`. The programs only observe. They change no return value, block
no call and write to no user memory.

## Requirements

- Linux 5.8 or later with `CONFIG_DEBUG_INFO_BTF`, on amd64 or arm64.
- Root, or `CAP_BPF` and `CAP_PERFMON`. `CAP_SYS_PTRACE` and
  `CAP_DAC_READ_SEARCH` are needed to read `/proc` of other users. Before 5.11
  `CAP_SYS_RESOURCE` is needed too.
- The host's PID namespace. In a container, use `--pid=host` or `hostPID: true`.
- `tracefs` for the system-call hooks. Without it, file events are missing.

## Build

```
make -C bpf
```

This needs clang 18, `llvm-strip` and the libbpf headers. It writes the objects to
`internal/sensor/objects/`. There is no `vmlinux.h`: `kernel_types.h` declares the
few fields that are read, and the loader takes the real offsets from the kernel.

`records.h` is the layout of the records. `internal/sensor/record.go` has the same
offsets, and a test compares the two files.

## Hooks

| Program | Hook | Needed |
|---|---|---|
| `on_fork`, `on_exec`, `on_exit` | `sched_process_fork`, `_exec`, `_exit` | yes |
| `on_connect` | `inet_sock_set_state`, new state `SYN_SENT` | no |
| `on_oom_adj` | `oom_score_adj_update` | no |
| `on_signal` | `signal_generate`, `SIGTERM` and `SIGKILL` only | no |
| `on_landlock` | `landlock_restrict_self` | no |
| `on_open*` | `open`, `openat`, `openat2` | no |
| `on_chmod`, `on_fchmodat*` | `chmod`, `fchmodat`, `fchmodat2`, setuid bit only | no |
| `on_unlink*` | `unlink`, `unlinkat`, temporary and web directories only | no |

A hook that is not needed and does not attach is logged once and listed in
`Stats.Missing`.

Opens are filtered in the kernel. An open is sent when a path component is on the
watch list (`internal/sensor/watch.go`), or when a file is created under `/tmp`,
`/var/tmp`, `/dev/shm`, `/var/www`, `/srv` or `/usr/share/nginx`. Opens of
`/proc/<pid>/environ`, `cmdline`, `status` and `oom_score_adj` are never sent one
by one. One record follows when a process has opened the same file for 8 processes
within a second, and another at each doubling, at most eight in one second.

## Blind spots

- `io_uring` opens, unlinks and changes files without these system calls. TCP
  connections made that way are still seen.
- 32-bit programs on a 64-bit kernel do not reach the system-call hooks. Their
  processes, connections and signals are seen.
- A path is read when the call starts. If its page is not in memory yet, the path
  is lost. `Stats.Unreadable` counts this. The caller can also change the path
  after it was read.
- Symbolic links are not resolved. A link to a secret file has the name of the
  link.
- A relative path is matched as written. `cat .env` is seen, `cat credentials`
  inside `~/.aws` is not. Files created with a relative path are not reported.
- `fchmod` on an open descriptor is not watched.
- UDP and raw sockets are not watched.
- `/proc` reads are counted for each process. A loop that starts one `cat` for each
  PID is not a sweep.
- `argv` is cut at 8192 bytes, and completed from `/proc` when the process still
  runs.
- When the ring buffer is full, records are lost. `Stats.Dropped` counts them.
- Programs in gVisor or a virtual machine do not call this kernel.
- Whoever has root can stop the sensor.

## State of testing

The C code was written on a machine without clang. It was reviewed by hand against
the rules of the verifier, and the fields in `kernel_types.h` were looked up in the
BTF of one recent kernel. At that point it had not been compiled or loaded. The
workflow `kernel` does both, on amd64 and arm64, and runs `TestLive` against the
running kernel. Trust its result, not this paragraph. The cost per system call has
not been measured.

To run the test yourself, in a virtual machine and as root:

```
make -C bpf
go test -c -o sensor.test ./internal/sensor
sudo env SYSCADENCE_LIVE=required ./sensor.test -test.run TestLive -test.v
```

## Licence

The files in this directory are `GPL-2.0-only OR BSD-2-Clause`. The kernel offers
some of the helpers used here only to programs under a GPL-compatible licence.
