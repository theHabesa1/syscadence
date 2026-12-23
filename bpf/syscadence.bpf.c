// SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause
/*
 * Syscadence kernel sensor.
 *
 * It only observes: no program here changes a return value, blocks a call or
 * writes to user memory. Lifecycle events come from BTF tracepoints, whose
 * arguments are typed kernel pointers. System-call tracepoints are used for the
 * few calls whose arguments matter, and they filter before anything is sent.
 *
 * Kernel 5.8 or later with CONFIG_DEBUG_INFO_BTF: ring buffers and
 * bpf_ktime_get_boot_ns need it. See bpf/README.md for the blind spots.
 */
#include <linux/bpf.h>

#include "kernel_types.h"
#include "records.h"

#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>

#ifndef barrier_var
#define barrier_var(var) asm volatile("" : "+r"(var))
#endif

char LICENSE[] SEC("license") = "Dual BSD/GPL";

/* Constants from kernel headers that must not be mixed with kernel_types.h. */
#define AF_INET          2
#define AF_INET6         10
#define IPPROTO_TCP      6
#define TCP_SYN_SENT     2
#define SIGKILL          9
#define SIGTERM          15
#define SI_TIMER         -2
#define S_ISUID          04000
#define O_CREAT          0100      /* the same on x86 and arm64 */
#define O_PATH           010000000 /* the same on x86 and arm64 */
#define AT_FDCWD         -100
#define AT_REMOVEDIR     0x200
#define PIDTYPE_SID      3
#define NSEC_PER_SEC     1000000000ULL

#define FNV_OFFSET       0xcbf29ce484222325ULL
#define FNV_PRIME        0x100000001b3ULL

/* Values of the watched map. internal/sensor/watch.go fills it. */
#define WATCH_NAME       0x1 /* a whole path component */
#define WATCH_STEM       0x2 /* the part of a component before a dot */
#define WATCH_SWEEP(v)   (((v) >> 8) & 0xff) /* enum sc_sweep, or 0 */

#define SWEEP_MIN        8  /* distinct processes before a sweep is reported */
#define SWEEP_WORDS      16 /* 1024 bits */

/* Set by the loader. The sensor reads /proc for every exec and must not report
 * itself. */
const volatile __u32 self_tgid = 0;

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 8 << 20); /* the loader may change it */
} events SEC(".maps");

enum { COUNT_DROPPED, COUNT_UNREADABLE, COUNT_MAX };

/* Records lost because the ring buffer was full, and paths that could not be
 * read because their page was not in memory yet. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, COUNT_MAX);
	__type(key, __u32);
	__type(value, __u64);
} counters SEC(".maps");

/* Hash of a path component -> WATCH_* flags. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 256);
	__type(key, __u64);
	__type(value, __u32);
} watched SEC(".maps");

/*
 * Records too large for the 512-byte BPF stack are built here. Nothing can
 * overwrite one half-way. Only on_exec uses exec_scratch, and only system-call
 * tracepoints use path_scratch. Both run in process context, never from an
 * interrupt, and with preemption off. Where a newer kernel lets tracing programs
 * be preempted, it does not start the same program again on that CPU; it counts
 * a recursion miss instead, and the loader reports those.
 *
 * All other records are built on the stack, because signals and TCP states can
 * also change in an interrupt.
 */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct sc_exec);
} exec_scratch SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct sc_path);
} path_scratch SEC(".maps");

struct sweep_key {
	__u32 tgid;
	__u32 file; /* enum sc_sweep */
};

struct sweep_state {
	__u64 window_ns;
	__u32 targets;
	__u32 report_at;
	__u64 seen[SWEEP_WORDS];
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 1024);
	__type(key, struct sweep_key);
	__type(value, struct sweep_state);
} sweeps SEC(".maps");

/*
 * Context of a sys_enter_* tracepoint: eight bytes that belong to the kernel,
 * the call number, then one 64-bit slot per argument. Read only the arguments
 * the call really has: the kernel refuses to attach a program that reads past
 * the end of the event.
 */
struct sys_enter {
	__u64 common;
	__s64 nr;
	__u64 args[6];
};

static __always_inline void count(__u32 what)
{
	__u64 *n = bpf_map_lookup_elem(&counters, &what);

	if (n)
		(*n)++;
}

static __always_inline struct task_struct *current_task(void)
{
	return (struct task_struct *)bpf_get_current_task();
}

static __always_inline int is_self(void)
{
	return (__u32)(bpf_get_current_pid_tgid() >> 32) == self_tgid;
}

/*
 * emit sends the first size bytes of a record. The clamp is redundant in C.
 * barrier_var hides that from the compiler, so the verifier always sees a
 * bounded length even if the value was spilled to the stack on the way here
 * (kernels before 5.11 forget the bounds of spilled numbers).
 */
static __always_inline void emit(struct sc_header *h, __u64 size, __u64 max)
{
	barrier_var(size);
	if (size > max)
		size = max;
	h->size = size;
	if (bpf_ringbuf_output(&events, h, size, 0))
		count(COUNT_DROPPED);
}

/*
 * fill_header describes the process that task belongs to. Identity comes from
 * the thread-group leader: a worker thread has its own start time, and
 * real_parent points at the thread that called fork, not at its process.
 */
static __always_inline void fill_header(struct sc_header *h, __u16 kind,
					struct task_struct *task)
{
	struct task_struct *leader = BPF_CORE_READ(task, group_leader);
	struct task_struct *parent = BPF_CORE_READ(task, real_parent);
	struct signal_struct *sig = BPF_CORE_READ(task, signal);

	h->version = SC_VERSION;
	h->kind = kind;
	h->size = 0;
	h->time_ns = bpf_ktime_get_boot_ns();
	h->start_ns = BPF_CORE_READ(leader, start_boottime);
	h->parent_start_ns = BPF_CORE_READ(parent, group_leader, start_boottime);
	h->cgroup_id = bpf_get_current_cgroup_id();
	h->pid = BPF_CORE_READ(task, tgid);
	h->ppid = BPF_CORE_READ(parent, tgid);
	h->sid = BPF_CORE_READ(sig, pids[PIDTYPE_SID], numbers[0].nr);
	h->uid = BPF_CORE_READ(task, cred, uid.val);
	h->euid = BPF_CORE_READ(task, cred, euid.val);
	h->oom_score_adj = BPF_CORE_READ(sig, oom_score_adj);
	h->tty = BPF_CORE_READ(sig, tty) != 0;
	h->reserved = 0;
	bpf_core_read(h->comm, sizeof(h->comm), &leader->comm);
}

/* ---- process lifecycle ------------------------------------------------- */

SEC("tp_btf/sched_process_fork")
int BPF_PROG(on_fork, struct task_struct *parent, struct task_struct *child)
{
	struct sc_header h = {};

	/* A new thread is not a new process. */
	if (BPF_CORE_READ(child, pid) != BPF_CORE_READ(child, tgid))
		return 0;
	fill_header(&h, SC_FORK, child);
	emit(&h, sizeof(h), sizeof(h));
	return 0;
}

static __always_inline void read_stdio(struct sc_exec *e, struct file **fds, int n)
{
	struct file *file = 0;
	struct inode *inode;

	/* A failed read leaves zeroes, which means "closed or unknown". */
	bpf_probe_read_kernel(&file, sizeof(file), fds + n);
	inode = BPF_CORE_READ(file, f_inode);
	e->stdio_mode[n] = BPF_CORE_READ(inode, i_mode);
	e->stdio_rdev[n] = BPF_CORE_READ(inode, i_rdev);
}

/* The namespace a process lives in is that of its innermost PID number.
 * nsproxy->pid_ns_for_children is something else: it applies to children. */
static __always_inline struct upid *innermost_pid(struct task_struct *task)
{
	struct pid *pid = BPF_CORE_READ(task, thread_pid);
	struct upid *first = &pid->numbers[0];

	return first + BPF_CORE_READ(pid, level);
}

/*
 * The tracepoint runs right after the new program image is in place, so argv is
 * read from the new process itself and cannot be changed by another thread of
 * the caller. interp is the interpreter for scripts and the program file for
 * everything else, which matches argv[0] and /proc/<pid>/exe.
 */
SEC("tp_btf/sched_process_exec")
int BPF_PROG(on_exec, struct task_struct *task, int old_pid,
	     struct linux_binprm *bprm)
{
	struct file **fds;
	struct mm_struct *mm;
	struct sc_exec *e;
	struct upid *upid;
	__u64 start, total, len;
	__u32 zero = 0;

	e = bpf_map_lookup_elem(&exec_scratch, &zero);
	if (!e)
		return 0;
	fill_header(&e->h, SC_EXEC, task);
	e->reserved = 0;

	fds = BPF_CORE_READ(task, files, fdt, fd);
	read_stdio(e, fds, 0);
	read_stdio(e, fds, 1);
	read_stdio(e, fds, 2);

	upid = innermost_pid(task);
	e->pid_ns = BPF_CORE_READ(upid, ns, ns.inum);
	e->ns_pid = BPF_CORE_READ(upid, nr);
	upid = innermost_pid(BPF_CORE_READ(task, real_parent));
	e->parent_pid_ns = BPF_CORE_READ(upid, ns, ns.inum);

	/* The name of a container's cgroup holds the container ID. Reading it
	 * here also works for a command that is gone before user space looks. */
	e->cgroup[0] = 0;
	if (bpf_core_field_exists(task->cgroups))
		bpf_probe_read_kernel_str(e->cgroup, sizeof(e->cgroup),
					  BPF_CORE_READ(task, cgroups, dfl_cgrp, kn, name));
	e->exe[0] = 0;
	bpf_probe_read_kernel_str(e->exe, sizeof(e->exe), BPF_CORE_READ(bprm, interp));

	mm = BPF_CORE_READ(task, mm);
	start = BPF_CORE_READ(mm, arg_start);
	total = BPF_CORE_READ(mm, arg_end) - start;
	e->args_total = total > 0xffffffffULL ? 0xffffffff : total;
	len = total;
	barrier_var(len);
	if (len > SC_ARGS_MAX)
		len = SC_ARGS_MAX;
	/* The kernel has just written these pages, so a fault is unlikely. User
	 * space falls back to /proc/<pid>/cmdline when nothing was read. */
	if (bpf_probe_read_user(e->args, len, (const void *)start))
		len = 0;
	e->args_len = len;
	emit(&e->h, __builtin_offsetof(struct sc_exec, args) + len, sizeof(*e));
	return 0;
}

/*
 * One record per process: the leader's exit. If the leader ends first and other
 * threads go on, the record is early. 6.16 added a group_dead argument that is
 * exact, but reading it would stop the program from loading on older kernels.
 */
SEC("tp_btf/sched_process_exit")
int BPF_PROG(on_exit, struct task_struct *task)
{
	struct sc_pair r = {};

	if (BPF_CORE_READ(task, pid) != BPF_CORE_READ(task, tgid))
		return 0;
	fill_header(&r.h, SC_EXIT, task);
	r.value = BPF_CORE_READ(task, exit_code);
	emit(&r.h, sizeof(r), sizeof(r));
	return 0;
}

/* ---- network ------------------------------------------------------------ */

/*
 * The kernel sets the destination before it enters SYN_SENT, in the context of
 * the process that called connect. Multipath TCP reports its own socket and one
 * subflow per path; only the subflows are plain TCP, and only they are counted.
 */
SEC("tp_btf/inet_sock_set_state")
int BPF_PROG(on_connect, struct sock *sk, int oldstate, int newstate)
{
	struct sc_connect r = {};
	__u16 family;

	if (newstate != TCP_SYN_SENT)
		return 0;
	if (BPF_CORE_READ(sk, sk_protocol) != IPPROTO_TCP)
		return 0;
	family = BPF_CORE_READ(sk, __sk_common.skc_family);
	if (family == AF_INET)
		bpf_core_read(r.addr, 4, &sk->__sk_common.skc_daddr);
	else if (family == AF_INET6 &&
		 bpf_core_field_exists(sk->__sk_common.skc_v6_daddr))
		bpf_core_read(r.addr, 16, &sk->__sk_common.skc_v6_daddr);
	else
		return 0;
	fill_header(&r.h, SC_CONNECT, current_task());
	r.family = family;
	r.port_be = BPF_CORE_READ(sk, __sk_common.skc_dport);
	emit(&r.h, sizeof(r), sizeof(r));
	return 0;
}

/* ---- control ------------------------------------------------------------ */

/* The new value is already stored when this runs. The previous one is kept by
 * user space, which knows the value at fork and exec. */
SEC("tp_btf/oom_score_adj_update")
int BPF_PROG(on_oom_adj, struct task_struct *task)
{
	struct sc_pair r = {};

	fill_header(&r.h, SC_OOM_ADJ, current_task());
	r.target = BPF_CORE_READ(task, tgid);
	r.value = BPF_CORE_READ(task, signal, oom_score_adj);
	emit(&r.h, sizeof(r), sizeof(r));
	return 0;
}

/*
 * SIGTERM and SIGKILL sent by a process. The info argument is 0 or 1
 * (SEND_SIG_NOINFO, SEND_SIG_PRIV) when kernel code raises the signal; current
 * need not be the sender then. It is read from the context as a plain number,
 * because the verifier may restrict arithmetic on an argument that is not always
 * a valid pointer.
 */
SEC("tp_btf/signal_generate")
int BPF_PROG(on_signal, int sig, void *info, struct task_struct *task)
{
	struct sc_pair r = {};
	__u64 raw = 0;
	int code;

	if (sig != SIGTERM && sig != SIGKILL)
		return 0;
	bpf_probe_read_kernel(&raw, sizeof(raw), &ctx[1]);
	if (raw <= 1)
		return 0;
	code = BPF_CORE_READ((struct kernel_siginfo *)raw, si_code);
	if (code > 0 || code == SI_TIMER)
		return 0;
	fill_header(&r.h, SC_SIGNAL, current_task());
	r.target = BPF_CORE_READ(task, tgid);
	r.value = sig;
	emit(&r.h, sizeof(r), sizeof(r));
	return 0;
}

/* The call may still fail; what matters is that a process tries to lock itself
 * in just before it becomes a shell. */
SEC("tracepoint/syscalls/sys_enter_landlock_restrict_self")
int on_landlock(struct sys_enter *ctx)
{
	struct sc_pair r = {};

	fill_header(&r.h, SC_LANDLOCK, current_task());
	emit(&r.h, sizeof(r), sizeof(r));
	return 0;
}

/* ---- files -------------------------------------------------------------- */

static __always_inline __u32 watch_flags(__u64 hash)
{
	__u32 *flags = bpf_map_lookup_elem(&watched, &hash);

	return flags ? *flags : 0;
}

/*
 * is_watched walks the path once and hashes each component (FNV-1a). A name
 * such as ".aws" matches as a whole component; a stem such as ".env" also
 * matches ".env.production". This is a coarse filter: user space checks the
 * path against the catalog afterwards, so a hash collision costs one record.
 *
 * barrier_var keeps the compiler from turning the index into a pointer
 * comparison, which the verifier could not bound.
 */
static __noinline int is_watched(const char *path)
{
	__u64 hash = FNV_OFFSET;
	__u64 i;

	for (i = 0; i < SC_PATH_MAX; i++) {
		__u8 c;

		barrier_var(i);
		if (i >= SC_PATH_MAX)
			break;
		c = path[i];
		if (c == 0 || c == '/') {
			if (watch_flags(hash) & WATCH_NAME)
				return 1;
			if (c == 0)
				break;
			hash = FNV_OFFSET;
			continue;
		}
		if (c == '.' && (watch_flags(hash) & WATCH_STEM))
			return 1;
		hash = (hash ^ c) * FNV_PRIME;
	}
	return 0;
}

static __always_inline int has_prefix(const char *path, const char *want, const int n)
{
	int i;

#pragma clang loop unroll(full)
	for (i = 0; i < n; i++)
		if (path[i] != want[i])
			return 0;
	return 1;
}
#define HAS_PREFIX(path, want) has_prefix((path), (want), sizeof(want) - 1)

/* Directories where an intruder without root can write, plus web roots. New
 * files there are reported; the engine looks at their names. */
static __always_inline int in_drop_dir(const char *path)
{
	return HAS_PREFIX(path, "/tmp/") || HAS_PREFIX(path, "/var/tmp/") ||
	       HAS_PREFIX(path, "/dev/shm/") || HAS_PREFIX(path, "/var/www/") ||
	       HAS_PREFIX(path, "/srv/") || HAS_PREFIX(path, "/usr/share/nginx/");
}

/*
 * sweep_file recognises "/proc/<digits>/<file>" and returns enum sc_sweep, or 0
 * for every other path.
 */
static __always_inline __u32 sweep_file(const char *path, __u32 *target)
{
	__u64 hash = FNV_OFFSET;
	__u32 pid = 0;
	__u64 i, end;
	__u8 c;

	if (!HAS_PREFIX(path, "/proc/"))
		return 0;
	for (i = 6; i < 16; i++) {
		barrier_var(i);
		if (i >= 16)
			return 0;
		c = path[i];
		if (c < '0' || c > '9')
			break;
		pid = pid * 10 + (c - '0');
	}
	if (i == 6 || i >= 16 || path[i] != '/')
		return 0;
	for (end = i + 16, i++; i < end; i++) {
		barrier_var(i);
		if (i >= 32)
			return 0;
		c = path[i];
		if (c == 0) {
			*target = pid;
			return WATCH_SWEEP(watch_flags(hash));
		}
		hash = (hash ^ c) * FNV_PRIME;
	}
	return 0;
}

/*
 * sweep counts the distinct processes whose /proc file one opener has read
 * inside a second. It sends a record at 8 and again at each doubling, so the
 * consumer hears of a sweep before the kill that may follow it, and one window
 * never costs more than eight records. The bitmap can merge two PIDs that
 * differ by a multiple of 1024: the count is a lower bound.
 */
static __always_inline void sweep(struct sc_path *scratch, __u32 file, __u32 target)
{
	/* The path has been read; its buffer saves 88 bytes of stack. */
	struct sc_pair *r = (struct sc_pair *)scratch;
	struct sweep_key key = {
		.tgid = bpf_get_current_pid_tgid() >> 32,
		.file = file,
	};
	struct sweep_state *s;
	__u64 now = bpf_ktime_get_boot_ns();
	__u64 bit = 1ULL << (target & 63);
	__u64 word;

	s = bpf_map_lookup_elem(&sweeps, &key);
	if (!s) {
		struct sweep_state fresh = {
			.window_ns = now,
			.report_at = SWEEP_MIN,
		};

		bpf_map_update_elem(&sweeps, &key, &fresh, BPF_NOEXIST);
		s = bpf_map_lookup_elem(&sweeps, &key);
		if (!s)
			return;
	}
	if (now - s->window_ns > NSEC_PER_SEC) {
		s->window_ns = now;
		s->targets = 0;
		s->report_at = SWEEP_MIN;
		__builtin_memset(s->seen, 0, sizeof(s->seen));
	}
	/* Mask next to the access, so that the verifier sees the bound. */
	word = target >> 6;
	barrier_var(word);
	word &= SWEEP_WORDS - 1;
	if (s->seen[word] & bit)
		return;
	s->seen[word] |= bit;
	s->targets++;
	if (s->targets < s->report_at)
		return;
	s->report_at *= 2;
	r->target = file;
	r->value = s->targets;
	fill_header(&r->h, SC_SWEEP, current_task());
	emit(&r->h, sizeof(*r), sizeof(*r));
}

/* read_path copies a user path into the scratch record, or returns 0. */
static __always_inline struct sc_path *read_path(const void *user, __u64 *len)
{
	struct sc_path *r;
	__u32 zero = 0;
	long n;

	r = bpf_map_lookup_elem(&path_scratch, &zero);
	if (!r)
		return 0;
	n = bpf_probe_read_user_str(r->path, sizeof(r->path), user);
	if (n < 0)
		count(COUNT_UNREADABLE);
	if (n < 2) /* unreadable or empty */
		return 0;
	*len = n;
	return r;
}

static __always_inline void send_path(struct sc_path *r, __u16 kind, __s32 dirfd,
				      __u32 flags, __u32 mode, __u64 len)
{
	fill_header(&r->h, kind, current_task());
	r->flags = flags;
	r->mode = mode;
	r->dirfd = dirfd;
	r->path_len = len;
	emit(&r->h, __builtin_offsetof(struct sc_path, path) + len, sizeof(*r));
}

static __always_inline int handle_open(__s32 dirfd, const void *user, __u64 flags)
{
	struct sc_path *r;
	__u32 file, target = 0;
	__u64 len = 0;

	/* O_PATH gives a handle, not the contents. Sandboxes open many. */
	if ((flags & O_PATH) || is_self())
		return 0;
	r = read_path(user, &len);
	if (!r)
		return 0;
	file = sweep_file(r->path, &target);
	if (file) {
		sweep(r, file, target);
		return 0;
	}
	if (((flags & O_CREAT) && in_drop_dir(r->path)) || is_watched(r->path))
		send_path(r, SC_OPEN, dirfd, flags, 0, len);
	return 0;
}

/* open, chmod and unlink exist on x86 only, but musl uses them there, and so
 * does every shell in an Alpine container. */
SEC("tracepoint/syscalls/sys_enter_open")
int on_open(struct sys_enter *ctx)
{
	return handle_open(AT_FDCWD, (const void *)ctx->args[0], ctx->args[1]);
}

SEC("tracepoint/syscalls/sys_enter_openat")
int on_openat(struct sys_enter *ctx)
{
	return handle_open(ctx->args[0], (const void *)ctx->args[1], ctx->args[2]);
}

SEC("tracepoint/syscalls/sys_enter_openat2")
int on_openat2(struct sys_enter *ctx)
{
	__u64 flags = 0; /* first member of struct open_how */

	bpf_probe_read_user(&flags, sizeof(flags), (const void *)ctx->args[2]);
	return handle_open(ctx->args[0], (const void *)ctx->args[1], flags);
}

static __always_inline int handle_chmod(__s32 dirfd, const void *user, __u32 mode)
{
	struct sc_path *r;
	__u64 len = 0;

	if (!(mode & S_ISUID))
		return 0;
	r = read_path(user, &len);
	if (r)
		send_path(r, SC_CHMOD, dirfd, 0, mode & 07777, len);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_chmod")
int on_chmod(struct sys_enter *ctx)
{
	return handle_chmod(AT_FDCWD, (const void *)ctx->args[0], ctx->args[1]);
}

SEC("tracepoint/syscalls/sys_enter_fchmodat")
int on_fchmodat(struct sys_enter *ctx)
{
	return handle_chmod(ctx->args[0], (const void *)ctx->args[1], ctx->args[2]);
}

/* 6.6 and later */
SEC("tracepoint/syscalls/sys_enter_fchmodat2")
int on_fchmodat2(struct sys_enter *ctx)
{
	return handle_chmod(ctx->args[0], (const void *)ctx->args[1], ctx->args[2]);
}

/* A loop that runs dropped scripts removes each one afterwards. */
static __always_inline int handle_unlink(__s32 dirfd, const void *user)
{
	struct sc_path *r;
	__u64 len = 0;

	r = read_path(user, &len);
	if (r && in_drop_dir(r->path))
		send_path(r, SC_UNLINK, dirfd, 0, 0, len);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_unlink")
int on_unlink(struct sys_enter *ctx)
{
	return handle_unlink(AT_FDCWD, (const void *)ctx->args[0]);
}

SEC("tracepoint/syscalls/sys_enter_unlinkat")
int on_unlinkat(struct sys_enter *ctx)
{
	if (ctx->args[2] & AT_REMOVEDIR)
		return 0;
	return handle_unlink(ctx->args[0], (const void *)ctx->args[1]);
}
