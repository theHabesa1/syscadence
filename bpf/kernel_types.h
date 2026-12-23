/* SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause */
/*
 * The few kernel structures the sensor reads.
 *
 * Only the fields named here must exist in the running kernel. Their order and
 * the size of each structure do not matter: preserve_access_index makes clang
 * emit CO-RE relocations, and the loader fills in the real offsets from the
 * kernel's BTF. That is why this repository has no vmlinux.h.
 *
 * Exception: struct upid is used as an array element, so its size matters. It
 * has been { int; pointer } since 2.6.24.
 */
#ifndef SYSCADENCE_KERNEL_TYPES_H
#define SYSCADENCE_KERNEL_TYPES_H

#include <linux/types.h>

#pragma clang attribute push(__attribute__((preserve_access_index)), apply_to = record)

struct inode {
	unsigned short i_mode;
	unsigned int i_rdev;
};

struct file {
	struct inode *f_inode;
};

struct fdtable {
	struct file **fd;
};

struct files_struct {
	struct fdtable *fdt;
};

struct mm_struct {
	unsigned long arg_start;
	unsigned long arg_end;
};

struct ns_common {
	unsigned int inum;
};

struct pid_namespace {
	struct ns_common ns;
};

struct upid {
	int nr;
	struct pid_namespace *ns;
};

struct pid {
	unsigned int level;
	struct upid numbers[1]; /* one entry per nesting level in the kernel */
};

struct tty_struct;

struct signal_struct {
	struct pid *pids[4]; /* enum pid_type: PID, TGID, PGID, SID (4.19+) */
	struct tty_struct *tty;
	short oom_score_adj;
};

typedef struct {
	unsigned int val;
} kuid_t;

struct cred {
	kuid_t uid;
	kuid_t euid;
};

struct kernfs_node {
	const char *name;
};

struct cgroup {
	struct kernfs_node *kn;
};

struct css_set {
	struct cgroup *dfl_cgrp; /* the cgroup v2 membership */
};

struct task_struct {
	int tgid;
	int pid;
	int exit_code;
	__u64 start_boottime; /* 5.5+, real_start_time before */
	struct task_struct *real_parent;
	struct task_struct *group_leader;
	struct pid *thread_pid;
	struct mm_struct *mm;
	const struct cred *cred;
	struct files_struct *files;
	struct signal_struct *signal;
	struct css_set *cgroups;
	char comm[16];
};

struct linux_binprm {
	const char *interp;
};

struct in6_addr {
	__u8 bytes[16];
};

struct sock_common {
	__be32 skc_daddr;
	__be16 skc_dport;
	unsigned short skc_family;
	struct in6_addr skc_v6_daddr;
};

struct sock {
	struct sock_common __sk_common;
	__u16 sk_protocol; /* a plain u16 since 5.6, a bit-field before */
};

struct kernel_siginfo {
	int si_code;
};

#pragma clang attribute pop

#endif
