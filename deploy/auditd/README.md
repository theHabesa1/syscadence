# auditd

Use this folder on Linux hosts that already run auditd and where no eBPF sensor is allowed. It is the weakest of the four Linux sources: audit records say nothing about containers or about where the output of a process goes.

The rules are written for x86-64. The header of the file says what to remove on arm64. `saddr_fam` needs Linux 5.3 and audit 3.0 or later.

## Install

```sh
sudo cp 60-syscadence.rules /etc/audit/rules.d/
sudo augenrules --load
sudo auditctl -l | grep -c syscadence   # 21 rules
sudo auditctl -s                        # "lost" should stay at 0
```

If `augenrules` reports an error, `auditctl` stopped at that line and the rules after it are not active. The usual causes are a path that does not exist, and an audit package without a system call name.

Then add the home directories of your own accounts. Audit rules take no wildcards. The file has examples.

If you collect logs from more than one host, set `name_format = hostname` in `/etc/audit/auditd.conf`. Records then carry the host name. Both `log_format = RAW` and `ENRICHED` work.

## Read the output

```sh
sudo syscadence run --input auditd --file /var/log/audit/audit.log
sudo tail -F /var/log/audit/audit.log | syscadence run --input auditd --file -
sudo ausearch --raw --start today | syscadence run --input auditd --file -   # past events
```

Or in the file given to `syscadence run --config`:

```yaml
sources:
  - {type: auditd, file: /var/log/audit/audit.log}
```

Records of other rules in the same log do no harm. Those for known system calls are used as well.

## How records become events

One system call gives several records with the same time and serial number. The decoder joins them, also when records of different calls are mixed. An event is complete at the PROCTITLE or EOE record. Without either, it is released after two seconds of log time. At most 512 events wait at once.

Arguments in hex and arguments split over several records are put together again. An argument list that lost a record is marked as truncated.

## Known blind spots

- **Containers.** Nothing in the records names one. `agent.injected_exec` does not fire.
- **Standard streams.** Not recorded. `agent.captured_stdio` and `offense.socket_shell` do not fire. The terminal is known.
- **Start time.** Not recorded. When a PID is used again and the exit of its first process was not logged, two processes can be taken for one.
- **Processes that never call exec** show only their exit.
- **Processes ended by a signal** do not call `exit_group`, so their end is not logged. The `kill` that ended them is, if it was signal 9 or 15.
- **`openat2` in shared directories.** Its flags are behind a pointer that a rule cannot read, so no rule collects it there.
- **`fchmod`.** The log has the inode but no file name.
- **Paths relative to an open directory** are left out: the log names the directory only by number.
- **`oom_score_adj` and reads of `/proc` of many processes.** No rule collects them. `agent.oom_tag` and `agent.proc_sweep` do not fire.
- **io_uring.** Work done through it does not pass the system calls in these rules.
- **32-bit programs.** Only their start is collected.
- **Lost records.** When the queue is full, the kernel delays processes and then drops records. Watch `lost` in `auditctl -s`.

## What was checked

The decoder follows the record formats in the source of Linux 7.0 and is tested with synthetic records. A test checks that it knows each system call in the rules. The rules were not loaded on a live system, and their volume was not measured.
