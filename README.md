# Syscadence

Syscadence detects intrusions that are run by an autonomous AI agent, such as [ARTEX](https://github.com/BaaRai/ARTEX), PentAGI, HexStrike or Strix. It follows every process to the session it was born in, measures how that session behaves, and gives your SIEM one explained finding per session.

> **Status: early development.** The detection engine works and is tested against simulated sessions. The parts that connect it to a kernel, a log source or a SIEM are being added now. See [what works today](#what-works-today). Do not rely on it for protection yet.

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

## What works today

| Part | State |
|---|---|
| Process lineage, sessions, 25 host signals, two-axis scoring | Works, tested on simulated sessions |
| Credential redaction in all evidence | Works, tested; a safety net, not a guarantee |
| CloudTrail and Google Cloud audit log decoders | Work, tested on synthetic records |
| Rule format, loader and rule self-tests | Work |
| Linux eBPF sensor; Tetragon, Falco, auditd and Sysmon decoders | In progress |
| Cloud session engine (AWS, Google Cloud) | In progress |
| Rules and delivery for Rapid7 InsightIDR, Microsoft Sentinel, Google SecOps, AWS Security Hub, Sigma | In progress |
| Command-line program, packages, evaluation report | In progress |

What has **not** been done: no test on a live SIEM tenant, no calibration on real production traffic, and no measured detection rate yet. Weights and thresholds are starting values.

## Try the engine

You need Go 1.25 or newer.

```sh
git clone https://github.com/theHabesa1/syscadence
cd syscadence
go test ./...
```

`internal/engine/engine_test.go` is the best introduction. It plays whole sessions through the engine: sandboxed agents, a web shell, a reverse shell and a coding assistant used for an attack, and next to them the sessions that must stay quiet, such as builds, Ansible, monitoring and ordinary work with a coding assistant.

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
