# Falco

Use this folder when Falco already runs on your hosts. Written for Falco 0.45.2 (engine 0.65.0) with the `modern_ebpf` driver and the default container plugin.

| File | Purpose |
|---|---|
| `syscadence_rules.yaml` | Eight telemetry rules: process start and exit, connections, credential files, shared directories, setuid, kill |
| `syscadence_landlock_rules.yaml` | One optional rule for Landlock sandboxes |
| `syscadence.yaml` | Falco settings: JSON output, matching mode, output file |

The rules are not alerts. Their names start with `Syscadence Telemetry` and their priority is `INFO`. If Falco also sends alerts to a chat or a pager, filter them out there by priority or by the tag `syscadence_telemetry`.

## Install

```sh
sudo falco -V syscadence_rules.yaml
sudo falco -V syscadence_landlock_rules.yaml   # skip this file if it is reported as invalid
sudo cp syscadence_rules.yaml syscadence_landlock_rules.yaml /etc/falco/rules.d/
sudo cp syscadence.yaml /etc/falco/config.d/
sudo mkdir -p -m 0700 /var/log/falco
sudo systemctl restart falco
```

`rule_matching: all` matters. With Falco's default, `first`, an event stops at the first matching rule, so these rules and your detection rules would hide each other. The Falco documentation says that `all` can cost performance. On a busy host, run a second Falco with only these rules.

The output file holds command lines, and command lines can hold passwords. Keep it readable by root only.

## Read the output

```sh
sudo syscadence run --input falco --file /var/log/falco/syscadence.jsonl
sudo falco -c /etc/falco/falco.yaml -r syscadence_rules.yaml | syscadence run --input falco --file -
```

Or in the file given to `syscadence run --config`:

```yaml
sources:
  - {type: falco, file: /var/log/falco/syscadence.jsonl}
```

Records of other rules in the same file are ignored.

## What this source gives

Falco is the only sensor here, next to our own, that reports what the standard streams of a process are and whether it has a terminal. `agent.captured_stdio` and `offense.socket_shell` work with it. The parent and three more ancestors are on every exec record.

## Known blind spots

- **Arguments.** The first twelve are exact. Later ones are split at spaces. Falco cuts all arguments of a process at 4096 bytes; such records are marked as truncated.
- **Effective user.** Falco documents one user ID per process. The difference between real and effective user is not visible, so running a setuid copy of a shell is not seen. Creating it is.
- **`oom_score_adj` and reads of `/proc` of many processes.** No rule collects them. `agent.oom_tag` and `agent.proc_sweep` do not fire.
- **PIDs in containers.** The target of `kill` and the session ID are numbers inside the container. They are left out there, except for a session leader.
- **`fchmodat2`** was not found in the event table of the libs version we read. A setuid bit set through it is not seen.
- **Landlock.** Falco has only a generic event for it, without a result.
- **Failed opens and failed connections** are not collected.
- **Dropped events.** Falco drops events under load and logs that. Missing exits and execs make the timing signals wrong.

## What was checked

The decoder is tested with synthetic records. A test checks that the rules print every field the decoder reads, that each field name exists in the libs source we read, and that each credential path is known to the engine's catalog. `falco -V` was not run on these files, and the rules have not run on a live system.
