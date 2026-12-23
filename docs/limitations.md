# Limitations

Read this before you rely on Syscadence. It lists what the project cannot see, what nobody has tested, and what kind of change defeats each signal.

## State of testing

| Part | What was done | What was not done |
|---|---|---|
| Engine and scoring | Tests with simulated sessions | No calibration on real production traffic |
| Test corpus | Written by us, from source code and public reports | It is **synthetic**. It repeats our assumptions, so its results are better than reality. See [evaluation.md](evaluation.md) |
| Real agents | We ran none. The only recordings of a real agent that we can read are the public ones of silexi (Claude Code, an ARTEX worker, and HexStrike behind Claude). Most tools in them were stubs, and the recorder looked only every 20 ms | We do not know the detection rate for a real ARTEX, PentAGI, HexStrike or Strix session |
| Kernel sensor | The workflow `kernel` compiles it, loads it and runs a live test. Trust its latest result | No test of its cost or of its behaviour under heavy load |
| Tetragon, Falco, auditd, Sysmon | Decoders tested with made-up records in the documented format | Not checked against output of real installations |
| Rules for Rapid7, Sentinel, SecOps, Google Cloud | Generated and checked by our own tests; Sigma also by `sigma check` | **Not run on any real tenant.** A field can have another name in your log source |
| Deployment files | Checked by linters in CI | Not deployed to a real account or cluster |

All weights and thresholds are starting values. We chose them from source code and reports, not from measurements.

## Where the kernel sensor cannot see

- **No kernel access.** AWS Fargate, Lambda, Cloud Run and most other serverless platforms do not allow the sensor. Use the cloud audit logs there. They show what a stolen credential does, and nothing about processes.
- **Sandboxes with their own kernel.** Programs in gVisor or in a virtual machine (Kata, Firecracker) do not make system calls to the host kernel. Put a sensor inside.
- **`io_uring`.** Files that a program opens, changes or deletes through `io_uring` do not pass the system calls that the sensor watches. TCP connections and process starts are still seen.
- **32-bit programs on a 64-bit kernel.** Their file events are missing.
- **Links and relative paths.** Symbolic links are not resolved, and a relative path is matched as it was written.
- **UDP and raw sockets.** Not watched. A scanner that builds its own packets shows no connections.
- **Work inside one process.** The sensor sees programs start. An agent that does everything inside one Python process, with libraries and without a shell, shows only its files and connections.
- **What was there before.** Processes that ran before the sensor started are read from `/proc`. Their history is not known.
- **Lost events.** Under load the ring buffer can overflow. The sensor counts and reports the losses. Timing is unreliable then.
- **Root.** Whoever has root on the host can stop or blind the sensor. Send its records off the host, and raise an alert when a host goes silent.

[bpf/README.md](../bpf/README.md) has the full list for the kernel programs.

## What other sources lack

| Source | Main gaps |
|---|---|
| Tetragon | No standard streams, no terminal, arguments as one string |
| Falco | No effective user, no `oom_score_adj`, no sweeps over `/proc` |
| auditd | No standard streams, no container, long command lines are split and can be cut |
| Sysmon for Windows | No exit code, no standard streams. Linux-only signals do not apply |
| Sysmon for Linux | As above, and no DNS events |
| CloudTrail | Times in whole seconds, delivery after minutes, no data events unless you turn them on |
| Google Cloud audit logs | Reading data is not logged by default for most services |

The files in `deploy/` say more about each one. When a source cannot see something, the field is left out and the signal stays silent. The score is then lower than with the kernel sensor.

## The victim's view

Most signals describe the machine on which the agent **works**. On the machine that it attacks, only the effects can be seen: a web server that starts shells, a shell on a socket, a loop that runs files, secrets being read. The model traffic and the wrappers of the agent stay on the attacker's side. The table in [design.md](design.md) shows which signal works where.

Attacks that never start a process on your machine leave nothing for a process sensor. Examples are an SQL injection that only reads data, or a stolen session in a web application. Web logs, a WAF and the rules of [ThreatDefence](https://github.com/ThreatDefence/agentic-attack-detections) are the better tools there.

## How signals fail

Every signal can be avoided by somebody who tries. The design expects that: no single signal decides, and the signals differ in what it costs to avoid them. In general terms:

| Group | Fails when | Cost for the attacker |
|---|---|---|
| Names of frameworks, imported indicators | Something was renamed or an address changed | None |
| Tool names (`tool_fanout`, `tool_inventory`) | Tools are renamed, or replaced by scripts that the model writes | Low |
| Wrappers, marks, sandboxes, sweeps | The operator uses another build or another framework | Low to medium |
| Model traffic | The model runs elsewhere, behind a private relay, or its name is not on the list | Low to medium. Usual on a victim |
| Output shaping, time limits | The prompt asks for something else | Low |
| Pauses | The model is very fast or very slow, or many agents work in one session | Medium |
| Fresh shells, retries | The agent uses one long-lived program and not many commands | Medium. It changes how the agent works |
| Service shell, socket shell, setuid copy, drop directory, secret sweep | The attacker reaches the goal without that step | High. These are the steps themselves |

Slow work is a gap of its own. The engine judges a window of 45 minutes. An agent that sends a few commands an hour may never have enough evidence in one window.

## Where it will be wrong

- **Penetration testers with a coding assistant** look exactly like an attack, because they are one, with permission. Use an exception with an end date. See [tuning.md](tuning.md).
- **Security teams, CTF players and vulnerability scanners** raise `offensive-activity`.
- **Cloud posture scanners** list many services and are denied often. Exempt them from two signals only, by their exact role.
- **A new kind of automation** that we have not simulated can look like an agent.

`ai-agent-active` is not an accusation. It is an inventory record that says an assistant runs commands on this machine.

## What Syscadence does not do

- It does not block, kill or isolate anything. It reports.
- It does not decide who is behind an attack. A framework label says which tool left a trace.
- It does not replace EDR, a WAF, patching or network rules.
- It gives no proof that you are clean. No verdict means only that this program saw nothing.
