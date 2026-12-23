# What the sources show

This page holds the evidence behind the signals. Each claim has a file and line at a fixed commit, or a link to a public report. The last sections say what nobody has confirmed.

The method was reading. No tool on this page was built, run or installed for this project. A statement about source code says what the code does, not what was seen on a running system.

This page describes facts for defenders. It has no exploit steps and no advice on avoiding detection.

## Sources and commits

Paths below are relative to the repository at this commit.

| Short name | Repository | Commit | Date |
|---|---|---|---|
| BR | [BaaRai/ARTEX](https://github.com/BaaRai/ARTEX) | `ea1518404b8ff3f080e2ee568b5831ab783d74da` | 2026-12-23 |
| RJ | [RuoJi6/ARTEX](https://github.com/RuoJi6/ARTEX) | `04ecb98f26568f4cff6b07476188f8bbfdcc17cf` | 2026-12-23 |
| PentAGI | [vxcontrol/pentagi](https://github.com/vxcontrol/pentagi) | `bfe9bf15a5748c71d265cad6c1ef8eab293ce98b` | 2026-12-05 |
| HexStrike | [0x4m4/hexstrike-ai](https://github.com/0x4m4/hexstrike-ai) | `d689933ff579d839c676c82b231f8e98326c5f04` | 2026-08-03 |
| Strix | [usestrix/strix](https://github.com/usestrix/strix) | `cd443cebc7be1518a30fdc8e0c7b17bbc0528449` | 2026-12-22 |
| PentestGPT | [GreyDGL/PentestGPT](https://github.com/GreyDGL/PentestGPT) | `e8b1bb77d1ac00329675cec3b060aba971ec1ac8` | 2026-07-14 |
| silexi | [silexi/ai-pentest-agent-detection](https://github.com/silexi/ai-pentest-agent-detection) | `480dd22c09f5883b0947dd15d28bbdda77ea4dfa` | 2026-12-05 |
| hlin | [kelkalot/hlin](https://github.com/kelkalot/hlin) | `17ded36230a087d185472df629fbd0ae9b9cf040` | 2026-12-21 |
| TD | [ThreatDefence/agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections) | `2200180bcb1874b16d3c5dfe8f8a11c09fb43d5d` | 2026-12-22 |

BR and RJ are two active forks with the same name and different code. They differ in how they start commands, so each row says which one it means.

Public reports used here:

- DIVD and Merlon, [forensics report DIVD-2026-00014](https://csirt.divd.nl/downloads/DIVD-2026-00014/DIVD-2026-00014-forensics-report.pdf) (TLP:CLEAR). Page numbers are PDF pages.
- Huntress, [Detecting ARTEX intrusions](https://www.huntress.com/blog/detecting-artex-intrusions).
- Eye Security, [How we defended against an AI-driven attack](https://labs.eye.security/how-we-defended-against-an-ai-driven-attack/).
- Datadog Security Labs, [ARTEX agentic attacks on AWS environments](https://securitylabs.datadoghq.com/articles/artex-agentic-attacks-aws-environments/).

## How each tool runs a command

| Tool | How | Evidence |
|---|---|---|
| ARTEX (BR), sandbox on | `artex-exec-wrap --landlock=<mode> ... <timeout> -- bash -c <command>` in a container | `sandbox/docker.go:2349-2361`, `agent/sandbox.go:409` |
| ARTEX (BR), sandbox off | A link named `bash` in a directory `/tmp/artex-exec-*` points to the ARTEX program, which gives up its rights and becomes the real shell | `server/execpriv_unix.go:748-789` |
| ARTEX (RJ) | `sh -c 'echo $$ > <file>; exec "$@"' -- bash -c <command>` in a container | `internal/sandbox/manager.go:1407-1410` |
| PentAGI | `sh -c '<wrapper>; exec sh -c "$0"' <command>` through the Docker API, with a terminal | `backend/pkg/docker/flow_commands.go:9-24`, `backend/pkg/tools/terminal.go:225-231` |
| HexStrike | `/bin/sh -c <command>` from Python, output to pipes | `hexstrike_server.py:6876-6883` |
| Strix | `exec env STRIX_AGENT_ID=<id> bash -lc '<command>'` in a container | `strix/core/agent_processes.py:42-53` |
| PentestGPT | Has no shell of its own. It drives Claude Code or Codex with all permissions | `unified_agent/backends/claude_code.py:51-72`, `unified_agent/backends/codex.py:45-72` |

All of them start one new shell for each decision of the model, with the whole program in one argument. This follows from how tool calls work: one text in, one output and one exit code out. That is why it is a signal. Claude Code, Codex and other coding assistants have the same shape, so it says "an agent is driving" and nothing more.

## Evidence for each host signal

### Is an agent driving?

| Signal | What the sources show |
|---|---|
| `agent.inline_shells` | The table above. ARTEX uses a new shell for each call and keeps no shell state (BR `agent/sandbox.go:409`) |
| `agent.exec_chain` | One process becomes a wrapper, then the shell, with the same command: PentAGI `flow_commands.go:12-13`, Strix `agent_processes.py:53`, BR `cmd/artex-exec-wrap/main.go:128-145` |
| `agent.think_gaps` | Follows from the control loop. ARTEX has no fixed sleep for thinking; the pause is the time the model needs. For measured values see [Timing](#timing) |
| `agent.captured_stdio` | HexStrike uses pipes (`hexstrike_server.py:6876-6883`). BR attaches output without a terminal (`sandbox/docker.go:2187-2195`). PentAGI does ask for a terminal (`terminal.go:225-231`), so a missing terminal can never be a condition |
| `agent.bounded` | Limits and exit code 124: BR `cmd/artex-exec-wrap/main.go:163-172`. PentestGPT tells the model to use the `timeout` program (`pentestgpt_agent/src/pentestgpt_agent/agents.py:63-66`) |
| `agent.retry_mutation` | PentAGI refuses the third identical call in a row (`backend/pkg/providers/helpers.go:29,99-121`). HexStrike adds options to a failed command for nmap, gobuster and nuclei (`hexstrike_server.py:10364,10416,10472`) |
| `agent.output_shaping` | Tools cut long output before the model reads it: Strix `strix/config/settings.py:201-206`, BR `sandbox/types.go:87-89`. Section titles such as `===COUNTS===` are in output files of the DIVD case, and `==WEBCONFIG==` in the Huntress report |
| `agent.llm_egress` | ARTEX sends model traffic from its own process past the recording proxy (BR `agent/provider.go:705-707`). HexStrike's server calls no model at all; the model runs in the client, maybe on another host |
| `agent.proc_sweep` | PentAGI, Strix and ARTEX mark the processes of each command, later search `/proc` for the mark and kill what they find: `flow_commands.go:26-52`, `agent_processes.py:23-35`, BR `cmd/artex-exec-wrap/main.go:225-283` |
| `agent.oom_tag` | PentAGI's mark is its own `oom_score_adj` plus one (`flow_commands.go:12-13`) |
| `agent.sandbox_exec` | BR applies a Landlock policy and then becomes `bash`, for every command (`landlock/landlock_linux.go:175-179`, `cmd/artex-exec-wrap/main.go:665-711`). Other agent sandboxes do this too |
| `agent.injected_exec` | PentAGI, Strix and ARTEX inject commands into an idle container: `backend/pkg/docker/worker_spec.go:18-24`, `strix/runtime/docker_client.py:250-253`, BR `sandbox/docker.go:1849` |
| `agent.known_client` | PentestGPT is Claude Code or Codex under another supervisor. Strix sends the client name of Codex (`strix/config/codex.py:375-379`). A known name is therefore no proof of harmless work |

### Is the work offensive?

| Signal | What the sources show |
|---|---|
| `offense.tool_fanout` | Tools of many classes are part of every framework, for example BR `agent/tool_availability.go:20-28` and Strix `containers/Dockerfile:15-28,50-69` |
| `offense.tool_inventory` | BR asks for 33 tools in one command (`agent/tool_availability.go:20-28,143`). HexStrike runs `which` for 124 different tools, and again on each health check for those that are missing (`hexstrike_server.py:9023-9103,8649-8660`) |
| `offense.secret_sweep` | Public reports describe it. TD has a rule for the command-line form (`general/sentinel/hunting/19-...kql:14-39`). We use file opens, so that reads by a script count too |
| `offense.service_shell` | Huntress: `sqlservr.exe` starts `cmd.exe` and encoded PowerShell, more than 270 commands in under an hour |
| `offense.socket_shell` | A general sign of a reverse shell. Not specific to agents |
| `offense.capture_files` | DIVD: one command, one new output file with a random name. 3,259 output files were left behind (p. 66), pairs such as `i93cmd_1f677cf30f84.sh` with an `.out` file of the same name (p. 36) |
| `offense.mailbox_shell` | DIVD p. 46-47: a root loop looks into a directory once a second, runs each new file, writes the output next to it and deletes the input |
| `offense.setuid_shell` | DIVD: setuid copies of `/bin/bash`, run with `-p` |
| `offense.metadata_access`, `offense.target_fanout` | General signs. ARTEX itself blocks metadata addresses in its own tools (BR `server/dnslog.go:736`, `agent/sandbox.go:739`) |
| `offense.remote_retry` | As `agent.retry_mutation`, against one remote target |
| `offense.framework_artifact` | See the next section |

`offense.capture_files`, `offense.mailbox_shell` and `offense.setuid_shell` rest on **one** intrusion. The behaviour is documented, but the thresholds are not calibrated on a second case.

## Artefacts that name a framework

These are the patterns under `frameworks` in `internal/catalog/catalog.yaml`. Whoever runs the tool can change every one of them, so they give a label and a little weight.

| Artefact | Tool | Evidence |
|---|---|---|
| `artex-exec-wrap` | ARTEX | BR `sandbox/docker.go:2351` |
| `__artex-exec-drop` | ARTEX | BR `server/execpriv_unix.go:792` |
| `/tmp/artex-exec-*/` | ARTEX | BR `server/execpriv_unix.go:768` |
| `/tmp/artex-shell-<task>.sock` | ARTEX | BR `agent/sandbox_shell.go:116-122` |
| `/tmp/.artex-pgid-*` | ARTEX | RJ `internal/sandbox/manager.go:1225-1230` |
| Containers `artex-worker-*`, `artex-egress-*`, `artex-runner` | ARTEX | BR `sandbox/docker.go:1609`, `sandbox/types.go:135`, `docker-compose.yml:165-186` |
| Containers `artex-sbx-*` | ARTEX | RJ `internal/sandbox/types.go:315-318` |
| Variable `ARTEX_EXEC_TASK` | ARTEX | BR `agent/worker.go:323` |
| Variable `ARTEX_SANDBOX` | ARTEX | RJ `internal/sandbox/manager.go:741` |
| User agent `norma/<n>` | ARTEX and other programs on the same library | [Norma v0.4.14, `tool/webfetch.go`](https://raw.githubusercontent.com/BaaRai/Norma/v0.4.14/tool/webfetch.go) |
| User agents `artex-*` in CloudTrail | ARTEX | Datadog report. They are not in the public code, so the operators or the model chose them |
| Words such as `ARTX_PERSIST_OK`, `ARTEX_WRITE_PROBE`, `artex_control_marker` | ARTEX | Eye Security report. Chosen by the model |
| `oom_score_adj` and `exec sh -c "$0"` in one command | PentAGI | `backend/pkg/docker/flow_commands.go:12-13` |
| Containers `pentagi-terminal-<n>` | PentAGI | `backend/pkg/tools/terminal.go:594-607` |
| Variable `STRIX_AGENT_ID` | Strix | `strix/core/agent_processes.py:14` |
| Image `strix-sandbox` | Strix | `strix/config/settings.py:212-215` |
| `hexstrike_server.py`, `hexstrike_mcp.py` | HexStrike | file names in the repository |
| User agent `HexStrike-*` | HexStrike | `hexstrike_server.py:13287,13644` |
| `pentestgpt`, `pentestgpt_agent` | PentestGPT | program and package names in the repository |

## What a victim can see

The tools above run on the attacker's machine. A victim sees much less:

- ARTEX keeps the model on its own side. A victim never sees the model traffic.
- The code puts no fixed name on files at the victim. It tells the model the number of its task (`Intent id: <n>`, BR `agent/worker.go:623-625`), and the model then uses that number in names. DIVD found names such as `i93cmd_...` at scale (p. 66-67), and Huntress reports the same habit. It is a habit of the model and not a rule in the code.
- One fixed byte pattern comes from the code: the marks for pasted text around input to a remote shell (BR `agent/sandbox_shell.go:692-693`). TD already has a hunt for it.
- By default three workers work on one task (BR `server/manager.go:415-416`), so a victim sees a few streams that overlap.

### Callback names

The client for callbacks over DNS builds a label of 20 characters followed by 13 characters from a fixed alphabet, on any domain (BR `server/dnslog.go:238`). The public Interactsh clients have the same structure. The DNS rule matches the structure and does not name ARTEX.

## Timing

There is very little public data. These numbers come from two recordings in silexi's repository (MIT). Most tools in them were stubs, so the pauses are close to the time of the model.

| Recording | Pauses | Median | Range |
|---|---|---|---|
| Claude Code, `real_agent/claude_8.jsonl` | 17 | 3.1 s | |
| ARTEX worker, `real_artex/claude_worker.jsonl` | 10 | 4.7 s | 0.2 s to 23.2 s |

This is far too little for a threshold. hlin tested ARTEX in a lab and wrote: "Timing cannot carry the detection" (`DESIGN.md:170`). We follow that. `agent.think_gaps` has a limited weight and can never decide alone.

From the DIVD appendix (section 15.6) we counted 2,806 rows with a time and 2,214 names that end in random hex digits. The median pause within one task is 29 seconds. These are the times at which the attacker **fetched** the files, not the times at which the commands ran. The table is hard to read as text, so treat the counts as estimates.

## Why full ancestry

silexi measured a rule that needs the model connection and the attack tool in the same process. It found 8 of 8 real Claude Code sessions. When the agent wrote the tools into a script first, it found 0 of 8, because the tool was then a grandchild (`detection_kit/RAPOR.md:170-176`; the report is in Turkish). Its author suggests grouping by ancestor (`RAPOR.md:346`). Syscadence does that.

## Cloud

No clone of ARTEX has instructions for attacks on cloud accounts, so nothing about cloud behaviour can be read from the code. The cloud signals come from public reports, mainly Datadog, and from the documentation of AWS and Google Cloud.

| Fact | Source |
|---|---|
| `GetCallerIdentity` needs no permission and works even under an explicit deny | [AWS STS reference](https://docs.aws.amazon.com/STS/latest/APIReference/API_GetCallerIdentity.html) |
| EC2 answers a dry run with `DryRunOperation` or `UnauthorizedOperation` | [EC2 error codes](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/errors-overview.html) |
| ARTEX sessions listed many services one after another, and read logs with `FilterLogEvents` | Datadog report |
| `InvokeModel` and `Converse` are management events; `bedrock-mantle` inference is a data event and off by default | [Bedrock logging](https://docs.aws.amazon.com/bedrock/latest/userguide/logging-using-cloudtrail.html), [Mantle logging](https://docs.aws.amazon.com/bedrock/latest/userguide/logging-cloudtrail-mantle.html) |
| ARTEX calls Bedrock with a bearer token and not with a signature | BR `agent/bedrock_gateway.go:323` |

## Claims we checked and corrected

- ARTEX sends the sequence `HEAD /login`, `/signup`, `/app`, `/docs` only when an option is set or when the task mentions words from a list (BR `server/target_fingerprint.go:34-42`). By default it sends one `GET`. We do not use the sequence as a detection.
- HexStrike does not switch to another tool by itself. It returns a suggestion, and the calling model decides (`hexstrike_server.py:8741-8757`).
- PentAGI does not write long output to a file. It shortens it in memory (`backend/pkg/tools/executor.go:356-372`).
- The pacing profiles of ARTEX are off by default (BR `egress/egress.go:56,82-91`).

## Not confirmed

- No tool was run for this project. The order of system calls was read from source code.
- The way the real tools look in the eBPF sensor, Tetragon, Falco, auditd or Sysmon has not been recorded.
- The Norma library was read as single files over the web and not as a whole.
- Whether the names and times in the DIVD report belong to ARTEX is the judgement of its authors.
- The Huntress, Eye Security and Datadog articles were read as web pages. Their raw data is not public.
- No CloudTrail record of a real ARTEX session was available.
- Forks and renamed builds can behave differently. Only the commits above were read.
