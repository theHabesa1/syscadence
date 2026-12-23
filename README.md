# Syscadence

Syscadence detects intrusions that are run by an autonomous AI agent, such as [ARTEX](https://github.com/BaaRai/ARTEX), PentAGI, HexStrike or Strix. It follows every process to the session it was born in, measures how that session behaves, and gives your SIEM one explained finding per session.

> **Status: early development.** All parts are written and pass their own tests, but nothing has run on a live SIEM tenant or on production traffic. On recordings of real agents it still misses most short sessions. See [how well it works](#how-well-it-works) before you rely on it.

## The idea

An AI agent that attacks a machine leaves two kinds of traces. Syscadence scores them separately.

| Question | Examples of evidence |
|---|---|
| **Is an agent driving?** | Fresh one-shot shells whose text never repeats, pauses the length of a model's answer, a failed command tried again with a small change, output trimmed for a reader that is not a person, traffic to a model API |
| **Is the work offensive?** | Tools from several attack classes in one process tree, several kinds of secret file read, a web server that starts shells, a shell wired to a socket, a setuid copy of a shell |

The main alert, `agentic-attack`, needs both. This matters because each half alone is normal: a developer with a coding assistant looks like an agent, and a human penetration tester uses the same tools.

Three choices follow from that:

- **Full ancestry instead of parent and child.** Agents hide tools in scripts, `tmux`, `ssh` or `docker exec`. The session still holds together.
- **Behaviour before names.** Tool and framework names are trivial to change. They add weight and a label, never a verdict.
- **An explanation with every finding.** Each signal carries its weight, its strength and redacted evidence, so an analyst can check the arithmetic.

[docs/design.md](docs/design.md) lists every signal, its weight, and what an attacker's host and a victim can each see.

## How well it works

`syscadence eval` measures the engine. The full report, with every wrong result, is in [docs/evaluation.md](docs/evaluation.md).

| Test cases | Attack agents that raised an alert | Benign sessions that raised an alert | Anything else called an AI attack |
|---|---|---|---|
| Synthetic sessions, written from published reports | 24 of 24 | 2 of 30 | 0 of 36 |
| Recorded sessions of real agents, by silexi | **7 of 27** | 0 of 8 | 0 of 8 |

The recorded result is the one to take seriously. In most of the missed sessions a coding assistant ran one or two scanners against a local web app for about 20 seconds. The engine listed them as an active AI agent, but wants more evidence before it calls something an attack. Longer sessions give it that evidence; short ones do not. The synthetic sessions come from our own reading of reports, so they show that the logic works and not how it performs in the field.

## Install and run

You need Go 1.25 or newer.

```sh
git clone https://github.com/theHabesa1/syscadence
cd syscadence
go build -o syscadence ./cmd/syscadence
./syscadence replay --file testdata/traces/victim-web-shell.jsonl
```

The last command replays a simulated intrusion and prints the finding. To use it on your own logs:

```sh
./syscadence run --input falco --file /var/log/falco.json      # or tetragon, auditd, sysmon, cloudtrail, gcpaudit
./syscadence run --config syscadence.yaml                       # follow logs and deliver to a SIEM
```

## Connect it

| Where events come from | Guide |
|---|---|
| Linux kernel, through our own eBPF sensor | [bpf/](bpf), [deploy/systemd](deploy/systemd), [deploy/kubernetes](deploy/kubernetes) |
| Tetragon, Falco, auditd, Sysmon | [deploy/tetragon](deploy/tetragon), [deploy/falco](deploy/falco), [deploy/auditd](deploy/auditd), [deploy/sysmon](deploy/sysmon) |
| AWS CloudTrail | [deploy/aws](deploy/aws) |
| Google Cloud audit logs | [deploy/gcp](deploy/gcp) |

| Where findings go | Ready-made rules | Guide |
|---|---|---|
| Rapid7 InsightIDR | [compiled/rapid7](compiled/rapid7) | [deploy/rapid7](deploy/rapid7) |
| Microsoft Sentinel | [compiled/sentinel](compiled/sentinel) | [deploy/sentinel](deploy/sentinel) |
| Google SecOps | [compiled/secops](compiled/secops) | [deploy/secops](deploy/secops) |
| Google Cloud Logging | [compiled/gcp](compiled/gcp) | [deploy/gcp](deploy/gcp) |
| AWS Security Hub | | [deploy/aws](deploy/aws) |
| Any SIEM that reads Sigma, OCSF or JSON lines | [compiled/sigma](compiled/sigma) | |

The 34 rules in [detections/](detections) are the source. `syscadence compile` turns them into the files above, and also works for customers who only have logs and not our sensor. [docs/coverage.md](docs/coverage.md) shows which rule exists for which target.

## What has not been verified

- No SIEM tenant or cloud account was used. Queries follow the vendors' documentation and were not run by the vendors' tools.
- **The eBPF sensor is not ready for use.** The [kernel workflow](.github/workflows/kernel.yml) compiles it and runs it on real kernels. It passes every live check on Linux 6.1, 6.6, 6.12 and 6.18. On the Ubuntu 24.04 kernel of the GitHub runners it loses some file events without counting them, and on the newest stable kernel it missed a signal event. Until that is fixed, use Tetragon, Falco or auditd as the source. Compiled objects are not in the repository yet, so the `ebpf` source does not start from a plain build.
- Weights and thresholds are starting values. [docs/limitations.md](docs/limitations.md) lists the blind spots.

## Contributing

Contributions are welcome. The most useful ones are:

- **Benign traces that raise an alert.** False positives are the hardest part of this problem.
- **Behaviour of an agent framework that is not covered**, with a link to the source or report that shows it.
- **Results from a real SIEM tenant.**

Three rules keep the project usable for everyone:

1. A new signal needs a benign test it does not fire on, not only an attack it catches.
2. Do not copy code from ARTEX or its forks. They are licensed under AGPL-3.0. Record facts with a citation instead.
3. No exploit code, live malware, real credentials or personal data in issues, tests or traces.

## Credits

Syscadence builds on public work by others. [ThreatDefence/agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections) (MIT) is the most complete public collection of string, network and SIEM rules for these tools. Use it alongside this project. The measurements in [silexi/ai-pentest-agent-detection](https://github.com/silexi/ai-pentest-agent-detection) and [kelkalot/hlin](https://github.com/kelkalot/hlin) shaped the decision to use full ancestry and to never let timing decide on its own.

## Licence

[Apache License 2.0](LICENSE). ARTEX, Rapid7, Microsoft Sentinel and all other product names belong to their owners. This project is not affiliated with any of them.
