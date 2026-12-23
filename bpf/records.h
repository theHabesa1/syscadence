/* SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause */
/*
 * Records sent through the ring buffer.
 *
 * internal/sensor/record.go decodes them by hand, field by field, so this file
 * and that one must change together. Everything is little-endian: the sensor
 * supports amd64 and arm64 only. The assertions at the end pin each offset.
 * Raise SC_VERSION when an offset or a meaning changes.
 */
#ifndef SYSCADENCE_RECORDS_H
#define SYSCADENCE_RECORDS_H

#include <linux/types.h>

#define SC_VERSION  1
#define SC_COMM_LEN 16
#define SC_CGROUP_MAX 128
#define SC_EXE_MAX  256
#define SC_ARGS_MAX 8192
#define SC_PATH_MAX 512

enum sc_kind {
	SC_FORK     = 1,  /* sc_header */
	SC_EXEC     = 2,  /* sc_exec */
	SC_EXIT     = 3,  /* sc_pair: value = raw wait status */
	SC_CONNECT  = 4,  /* sc_connect */
	SC_OOM_ADJ  = 5,  /* sc_pair: target = changed process, value = new value */
	SC_SIGNAL   = 6,  /* sc_pair: target = receiving process, value = signal */
	SC_OPEN     = 7,  /* sc_path */
	SC_CHMOD    = 8,  /* sc_path */
	SC_UNLINK   = 9,  /* sc_path */
	SC_LANDLOCK = 10, /* sc_pair, both fields zero */
	SC_SWEEP    = 11, /* sc_pair: target = enum sc_sweep, value = distinct PIDs */
};

/* Which /proc/<pid>/ file a sweep reads. */
enum sc_sweep {
	SC_SWEEP_ENVIRON       = 1,
	SC_SWEEP_CMDLINE       = 2,
	SC_SWEEP_STATUS        = 3,
	SC_SWEEP_OOM_SCORE_ADJ = 4,
};

/*
 * The acting process. In a fork record it is the child, everywhere else the
 * process that caused the event. PIDs are thread-group IDs in the initial PID
 * namespace. Times are nanoseconds on the boot clock.
 */
struct sc_header {
	__u16 version;
	__u16 kind;
	__u32 size; /* whole record in bytes */
	__u64 time_ns;
	__u64 start_ns; /* (pid, start_ns) identifies a process */
	__u64 parent_start_ns;
	__u64 cgroup_id; /* cgroup v2 ID; meaningless on pure v1 hosts */
	__u32 pid;
	__u32 ppid;
	__u32 sid;
	__u32 uid;
	__u32 euid;
	__s16 oom_score_adj;
	__u8 tty; /* 1 when the session has a controlling terminal */
	__u8 reserved;
	char comm[SC_COMM_LEN];
};

struct sc_pair {
	struct sc_header h;
	__u32 target;
	__s32 value;
};

struct sc_connect {
	struct sc_header h;
	__u8 addr[16]; /* IPv4 uses the first four bytes */
	__u16 family;  /* 2 or 10 */
	__u16 port_be; /* network byte order */
	__u32 reserved;
};

struct sc_path {
	struct sc_header h;
	__u32 flags; /* open flags; zero for other kinds */
	__u32 mode;  /* new mode for chmod */
	__s32 dirfd;
	__u32 path_len; /* bytes used in path, including the NUL */
	char path[SC_PATH_MAX];
};

struct sc_exec {
	struct sc_header h;
	__u32 pid_ns;        /* PID namespace of the process */
	__u32 parent_pid_ns; /* ... and of its parent */
	__u32 ns_pid;        /* PID inside its own namespace; 1 = container init */
	__u32 args_len;      /* bytes used in args */
	__u32 args_total;    /* bytes the process really has, capped at 2^32-1 */
	__u32 stdio_rdev[3]; /* kernel dev_t: major << 20 | minor */
	__u16 stdio_mode[3]; /* i_mode of fd 0, 1, 2; 0 = closed or unreadable */
	__u16 reserved;
	char cgroup[SC_CGROUP_MAX]; /* last component of the cgroup v2 path */
	char exe[SC_EXE_MAX];
	char args[SC_ARGS_MAX]; /* NUL-separated; only args_len bytes are sent */
};

#define SC_OFFSET(type, field, want)                                           \
	_Static_assert(__builtin_offsetof(struct type, field) == (want),       \
		       #type "." #field " moved: update record.go")

_Static_assert(sizeof(struct sc_header) == 80, "sc_header: update record.go");
SC_OFFSET(sc_header, size, 4);
SC_OFFSET(sc_header, time_ns, 8);
SC_OFFSET(sc_header, start_ns, 16);
SC_OFFSET(sc_header, parent_start_ns, 24);
SC_OFFSET(sc_header, cgroup_id, 32);
SC_OFFSET(sc_header, pid, 40);
SC_OFFSET(sc_header, ppid, 44);
SC_OFFSET(sc_header, sid, 48);
SC_OFFSET(sc_header, uid, 52);
SC_OFFSET(sc_header, euid, 56);
SC_OFFSET(sc_header, oom_score_adj, 60);
SC_OFFSET(sc_header, tty, 62);
SC_OFFSET(sc_header, comm, 64);

_Static_assert(sizeof(struct sc_pair) == 88, "sc_pair: update record.go");
SC_OFFSET(sc_pair, target, 80);
SC_OFFSET(sc_pair, value, 84);

_Static_assert(sizeof(struct sc_connect) == 104, "sc_connect: update record.go");
SC_OFFSET(sc_connect, addr, 80);
SC_OFFSET(sc_connect, family, 96);
SC_OFFSET(sc_connect, port_be, 98);

_Static_assert(sizeof(struct sc_path) == 96 + SC_PATH_MAX, "sc_path: update record.go");
SC_OFFSET(sc_path, flags, 80);
SC_OFFSET(sc_path, mode, 84);
SC_OFFSET(sc_path, dirfd, 88);
SC_OFFSET(sc_path, path_len, 92);
SC_OFFSET(sc_path, path, 96);

_Static_assert(sizeof(struct sc_exec) == 504 + SC_ARGS_MAX, "sc_exec: update record.go");
SC_OFFSET(sc_exec, pid_ns, 80);
SC_OFFSET(sc_exec, parent_pid_ns, 84);
SC_OFFSET(sc_exec, ns_pid, 88);
SC_OFFSET(sc_exec, args_len, 92);
SC_OFFSET(sc_exec, args_total, 96);
SC_OFFSET(sc_exec, stdio_rdev, 100);
SC_OFFSET(sc_exec, stdio_mode, 112);
SC_OFFSET(sc_exec, cgroup, 120);
SC_OFFSET(sc_exec, exe, 248);
SC_OFFSET(sc_exec, args, 504);

#endif
