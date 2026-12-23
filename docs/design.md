# Design

Syscadence finds intrusions that are run by an AI agent, such as ARTEX, PentAGI, HexStrike or Strix. It watches what the kernel sees, follows each session across its whole process tree, and reports one explained verdict per session to the SIEM you already have.

## Why it is built this way

| Observation | Decision |
|---|---|
| Public rules already cover strings, addresses and user agents very well. | We do not compete with them. We import their indicators as labels and work on behaviour. |
| A published rule that needed the attack tool to be a direct child of the agent caught 8 of 8 sessions, then 0 of 8 when the agent put its tools in a script. | Every event is tied to a session through **full ancestry**, recorded at fork and exec time. |
| Claude Code, Codex and ARTEX start shells in the same way. One attack framework, PentestGPT, *is* Claude Code or Codex with a different supervisor. | Two separate scores: **is an agent driving**, and **is the work offensive**. The main alert needs both. A known coding agent never lowers a score. |
| hlin tested ARTEX in a range and found that timing cannot carry a detection. | Cadence is one capped signal. It can never raise a verdict alone. |
| Rapid7 custom rules see one event at a time. YARA-L has no previous-row function. | Correlation happens in the engine. The SIEM gets one verdict and needs a simple rule. |
| Customers without our sensor still need cover. | The same repository compiles stand-alone rules for process, cloud, web and DNS logs. |

## Data flow

```
 eBPF sensor ─┐
 Tetragon ────┤                 ┌─ lineage ─ session ─ signals ─┐
 Falco ───────┼─ event.Event ───┤                               ├─ two-axis score ─ verdict ─ sinks
 auditd ──────┤                 └─ cloud sessions ──────────────┘                              │
 Sysmon ──────┤                                                                                ├─ Rapid7 InsightIDR
 CloudTrail ──┤                                                                                ├─ Microsoft Sentinel
 GCP audit ───┘                                                                                ├─ Google SecOps, Cloud Logging
                                                                                               ├─ AWS Security Hub
 detections/*.yaml ─ compiler ─ LEQL, KQL, YARA-L, GCP alert policies, Sigma                    └─ OCSF, JSON lines
```

## Packages

| Path | Responsibility |
|---|---|
| `internal/event` | The one normalised event. Its JSON form is the native trace format. |
| `internal/verdict` | The one output record. Field names are a public contract. |
| `internal/catalog` | Shared vocabulary: tools by class, shells, services, model hosts, secret paths, framework artefacts. |
| `internal/score` | Noisy-OR per axis and the decision table. |
| `internal/redact` | Masks credentials before anything leaves the host. |
| `internal/lineage`, `internal/engine` | Process tree, sessions, host signals. |
| `internal/cloud` | Sessions and signals for cloud control-plane logs. |
| `internal/sensor`, `bpf/` | The Linux eBPF sensor. |
| `internal/source/*` | Decoders for other sensors and cloud logs. |
| `internal/sink` | Delivery to each SIEM. |
| `internal/rules`, `detections/` | Detection source and the compiler. |
| `internal/feeds`, `feeds/` | Imported indicators, used as labels. |
| `internal/simulate`, `internal/eval` | Synthetic sessions and the measurement of hits and false alarms. |

## Sessions

A session starts at the highest ancestor below a *boundary* process (init, sshd, a container shim, cron). Parent links are recorded when a process is created, so a later `setsid`, double fork or re-parenting does not detach it. A process that was injected into a container from outside (`docker exec`) has no useful ancestor, so all injected processes of one container form one session. The same holds for `ssh host 'command'`: each command has its own connection, so the commands of one user without a terminal are kept together.

A session is made of *commands*. A command is one decision of whoever is in control: the text handed to a one-shot shell, a program sent to a raw shell without a terminal, or a script file that a loop picked up from a drop directory. Commands typed at a terminal are recorded too, but they never count as evidence for an agent: people also correct their typing and pause to think.

A session is measured at most once per second and less often as it grows. A verdict is sent when a class is first reached, when the severity rises, and when the score has grown by ten points and five minutes have passed. Its ID stays the same and its revision grows.

## Decision table

| Agent axis | Offensive axis | Verdict | Severity |
|---|---|---|---|
| high | high, from two or more observations | `agentic-attack` | high or critical |
| low | high, from two or more observations | `offensive-activity` | medium |
| high | low | `ai-agent-active` | informational; medium on servers |
| low | low | none | |

Signals on one axis combine as `1 - Π(1 - weight × strength)`. A signal can never add more than its weight, the order does not matter, and every signal appears in the verdict with its evidence, so an analyst can check the arithmetic.

Both axes also need at least two independent observations, so one tool name or one odd process can never raise an alert. Tools from three or more classes count as several observations, because each is a separate decision.

## Host signals

| ID | Axis | Weight | What is measured |
|---|---|---|---|
| `agent.inline_shells` | agent | 0.35 | Many fresh `sh -c` shells whose command text hardly ever repeats |
| `agent.exec_chain` | agent | 0.30 | One PID that execs again and passes the same command on |
| `agent.think_gaps` | agent | 0.30 | Pauses of model length between the end of one command and the next |
| `agent.captured_stdio` | agent | 0.15 | Shell output goes to pipes or sockets and there is no terminal |
| `agent.bounded` | agent | 0.15 | Commands run under `timeout`, exits with 124 or 137 |
| `agent.retry_mutation` | agent | 0.30 | After a failure, the same program runs again with a small change |
| `agent.output_shaping` | agent | 0.20 | `2>&1 \| head -n`, `=== banner ===` lines, sentinel echoes |
| `agent.llm_egress` | agent | 0.45 | A process of the session talks to a model API |
| `agent.proc_sweep` | agent | 0.35 | One process reads the same `/proc` file for most PIDs, then kills several |
| `agent.oom_tag` | agent | 0.45 | A shell raises its own `oom_score_adj` by one and execs again (PentAGI) |
| `agent.sandbox_exec` | agent | 0.30 | Landlock is applied and the same PID becomes a shell, again and again (ARTEX) |
| `agent.injected_exec` | agent | 0.25 | Many different commands injected into one container |
| `agent.known_client` | agent | 0.40 | A known coding agent is in the ancestry |
| `offense.tool_fanout` | offensive | 0.60 | Offensive tools from several classes under one ancestor |
| `offense.tool_inventory` | offensive | 0.45 | A burst of lookups for offensive tools |
| `offense.secret_sweep` | offensive | 0.55 | Several kinds of secret file opened |
| `offense.service_shell` | offensive | 0.55 | A web server or database started a shell |
| `offense.socket_shell` | offensive | 0.60 | A shell whose standard input and output are a socket |
| `offense.target_fanout` | offensive | 0.40 | Many destination addresses or ports |
| `offense.metadata_access` | offensive | 0.35 | The session reached the cloud metadata service |
| `offense.capture_files` | offensive | 0.40 | A new output file with a random name for each command |
| `offense.mailbox_shell` | offensive | 0.55 | A loop that runs each new file from a drop directory |
| `offense.setuid_shell` | offensive | 0.60 | A setuid copy of a shell was made or used |
| `offense.remote_retry` | offensive | 0.25 | Retry mutation aimed at a remote target |
| `offense.framework_artifact` | offensive | 0.45 | A known framework's own artefact, or a connection to an address on an imported indicator list |

### What each side can see

Most signals describe the machine the agent works *on*. They do not all apply to the same machine.

| Vantage | What is visible |
|---|---|
| The host that runs the agent: a tester's box, an insider's laptop, a compromised server used as a pivot | Everything on the agent axis, including model traffic, wrappers, tags and sandboxes. Offensive tools run here. |
| The victim | Only what a service, a login or a planted loop was made to run: `service_shell`, `socket_shell`, `mailbox_shell`, `setuid_shell`, `secret_sweep`, `capture_files`, `metadata_access`, and from the agent axis the shape, the pauses, the retries and the captured output. ARTEX keeps its model on its own side, so a victim never sees model traffic. |

The victim signals `capture_files`, `mailbox_shell` and `setuid_shell` rest on one published intrusion report. They are sound as behaviour, but nobody has calibrated their thresholds on a second case.

## Cloud signals

Cloud sessions are keyed by account, credential and source address.

| ID | Axis | Weight | What is measured |
|---|---|---|---|
| `cloud.cadence` | agent | 0.30 | Bursts of calls separated by model-length pauses (one-second resolution) |
| `cloud.retry_mutation` | agent | 0.30 | A denied action followed at once by a neighbouring action on the same service |
| `cloud.identity_opener` | agent | 0.15 | `GetCallerIdentity` or its equivalent opens the session |
| `cloud.scripted_client` | agent | 0.20 | SDK or tool user agent, or several clients on one credential |
| `cloud.sustained_novelty` | agent | 0.30 | Actions keep changing instead of repeating, as in an exploration |
| `cloud.permission_probe` | offensive | 0.55 | Denied or dry-run calls across many different actions |
| `cloud.service_breadth` | offensive | 0.45 | Listing calls across many services in a short time |
| `cloud.secret_reads` | offensive | 0.55 | Secrets listed and then read in bulk |
| `cloud.persistence` | offensive | 0.50 | New keys, logins or role grants created by the same credential |
| `cloud.model_abuse` | offensive | 0.40 | The credential starts to use model APIs it had only just discovered |
| `cloud.defense_evasion` | offensive | 0.55 | Trails, detectors or audit configuration stopped |
| `cloud.framework_artifact` | offensive | 0.45 | A known framework's user agent |

All weights and thresholds are starting values chosen from source-code review and public reports. `docs/evaluation.md` records how they behave on the test corpus and what has not been measured.

## Rules for contributors

- Sensor input is written by attackers. Decoders must not panic, must bound memory, and must treat every string as data.
- "Unknown" is not "no". Leave a field out when the sensor cannot see it.
- Never collect whole environments, file contents or request bodies.
- Do not copy code from ARTEX or its forks (AGPL-3.0). Record facts with a citation.
- A new signal needs a benign trace that it does not fire on, not only an attack trace that it does.
