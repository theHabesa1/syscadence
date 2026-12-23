# Prior art

Many people work on this problem. This page says whose work we use, what we learned from it, and what we do in another way. If something is missing or wrong, please open an issue.

We read the repositories in the first table at the commits listed in [research.md](research.md) or below. We did not run them. What we say about their tests is what their authors report.

## Used directly

| Project | Licence | What we use |
|---|---|---|
| [ThreatDefence/agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections) at `2200180` | MIT | The indicator list, unchanged, as labels. See [feeds/threatdefence/SOURCE.md](../feeds/threatdefence/SOURCE.md) |

This is the most complete public collection we found: folders for more than 80 frameworks, rules for many SIEMs and network sensors, and a list in which every indicator names its source. **Use it next to Syscadence.** It covers names, addresses, user agents and web traffic, which we do not try to repeat. Improvements to indicators belong there and not here.

## Read and learned from, not copied

| Project | Licence | What it taught us |
|---|---|---|
| [silexi/ai-pentest-agent-detection](https://github.com/silexi/ai-pentest-agent-detection) at `480dd22` | MIT | Recordings of real agents, and an honest negative result: a rule that needs the tool to be a direct child missed 8 of 8 sessions once the agent used a script. This is why we follow full ancestry. The only public pauses we could measure come from these recordings |
| [kelkalot/hlin](https://github.com/kelkalot/hlin) at `17ded36` | Apache-2.0 | A live engine for web and network traffic, tested against ARTEX in a lab. "Timing cannot carry the detection" (`DESIGN.md:170`) is why timing is a limited signal here. Two different weak signals together make a finding, which is easy to explain |
| [BLuef0x27/artex-detection-kit](https://github.com/BLuef0x27/artex-detection-kit) at `07fc6a4` | Apache-2.0 | Model traffic means different things on a server and on a laptop. Our `host_role` follows that idea |
| [hector-hermathena/hermathena-open-tools](https://github.com/hector-hermathena/hermathena-open-tools) at `979371c` | Apache-2.0 | Which EventBridge rule state is needed to see read-only calls. Counts there are for the whole account; ours are for each credential |
| [jusso-dev/haveibeenartexed-sentinel](https://github.com/jusso-dev/haveibeenartexed-sentinel) at `9a78437` | MIT | Careful use of indicators: alert only on medium and high confidence, and leave out shared model providers |
| [ja1sh/artex-defense](https://github.com/ja1sh/artex-defense) at `f85ee61` | MIT; part of it Detection Rule License 1.1 | Ordered pairs of events across sources |
| [darkfibr/artex-forensics](https://github.com/darkfibr/artex-forensics) at `ec0389c` | MIT and CC-BY-4.0, as its README says | What unmodified binaries look like |
| [ShanHolo/artex-detection-engineering](https://github.com/ShanHolo/artex-detection-engineering) at `8544c9c` | No licence for the rules; the data is CC BY-NC 4.0 | Two sensors on one host disagree about what ran. We took no content |
| [thinkst/artex-killa](https://github.com/thinkst/artex-killa) at `5cbd5ae` | No licence | A decoy that agents fall for. We took no content |

## Similar goals

We know these projects from their web pages only and have not read their code.

| Project | Licence, as its page says | How it relates |
|---|---|---|
| [agentic-threat-defense/aof-defense](https://github.com/agentic-threat-defense/aof-defense) | Apache-2.0 | Scores timing, process lineage and sessions, also for Google Cloud logs. Works on recorded logs |
| [StrangeAssembly/sandwatch](https://github.com/StrangeAssembly/sandwatch) | Apache-2.0 | An eBPF sensor with scoring. Watches an agent container that you run yourself |
| [kennysarnoski-jarvis/aris-sentinel](https://github.com/kennysarnoski-jarvis/aris-sentinel) | Apache-2.0 | Scores how a model talks to itself in commands, on top of Falco |
| [ghadeb/artex-detection-rules](https://github.com/ghadeb/artex-detection-rules) | MIT | Has Falco and Kubernetes audit rules |
| [w-index-m/ai-agent-attack-defense](https://github.com/w-index-m/ai-agent-attack-defense) | MIT | Sigma, Falco and Datadog rules |
| [Elastic detection rules](https://github.com/elastic/detection-rules) | Elastic License v2 | Good rules for the task numbers and section titles that agents leave in commands. We wrote our own logic and copied nothing |

## What we do in another way

- **One finding for each session.** Most rule sets raise one alert for each event. We follow a session across its whole process tree and send one record that grows.
- **Two questions.** We score "is an agent driving" and "is the work offensive" apart, and the main alert needs both.
- **A sensor in the kernel** that also sees what the standard streams of a shell are and which processes mark and sweep others.
- **One rule source for several SIEMs**, with Rapid7 LEQL and Google SecOps YARA-L among them.

None of these ideas is new alone. Timing, lineage, scores and eBPF sensors for agents all exist in the projects above.

## Licence rules

- MIT and Apache-2.0: may be used with their notices. They go into [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md).
- Detection Rule License 1.1: author and link must stay in the rule and in its alerts. We have no such rule today.
- No licence, or a licence that forbids commercial use: cite, never copy.
- Elastic License v2: never copy queries or patterns.
- ARTEX and its forks, AGPL-3.0: record facts with a citation, never copy code.
