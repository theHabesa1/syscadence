# Tuning

The shipped weights and thresholds are starting values. They come from source code and public reports, not from your network. Plan some time to look at results before anybody is woken up by them.

## A way to start

1. **Set `host_role`.** On a `server`, an agent that drives a shell is a medium finding by itself. On a `workstation` or in `ci` it is an inventory record.
2. **Write to a local file first** (`type: jsonl`). Read the verdicts for one or two weeks.
3. **Look at the signals, not at the score.** Each signal has a summary, a strength and samples. The `metrics` of a verdict hold the raw numbers, such as the number of commands and the median pause.
4. **Fix causes with narrow exceptions**, as described below.
5. **Then connect the SIEM** and alert on `agentic-attack`. Look at `offensive-activity` once a day. Keep `ai-agent-active` as an inventory, or turn it off.

## How a decision is made

Each signal has a fixed weight and a measured strength from 0 to 1. The signals of one axis are combined as `1 - Π(1 - weight × strength)`.

| Class | Needs | Severity |
|---|---|---|
| `agentic-attack` | Both axes reach their threshold | high, or critical from a score of 85 |
| `offensive-activity` | Only the offensive axis | medium |
| `ai-agent-active` | Only the agent axis | medium on a server, otherwise informational |

An axis also needs at least two observations. One strong signal is never enough.

An example with two offensive signals: a service shell at full strength (weight 0.55) and three kinds of secrets (weight 0.55, strength 0.8) give `1 - 0.45 × 0.56 = 0.75`. This is above 0.55, so the session is offensive.

## Settings

```yaml
host_role: server
engine:
  window: 45m                  # 1m to 24h
  report_agent_activity: true
  update_interval: 5m          # shortest time between two updates of one verdict
  policy:
    agent_threshold: 0.55
    offensive_threshold: 0.55
    min_agent_signals: 2
    min_offensive_signals: 2
cloud:
  window: 30m
  policy:
    agent_threshold: 0.55
    offensive_threshold: 0.55
```

- **`window`**: a longer window finds slower agents. It needs more memory and gives separate activities more time to add up.
- **`offensive_threshold`**: the first one to raise if `offensive-activity` is too noisy. 0.65 asks for clearly more evidence.
- **`agent_threshold`**: raise it if ordinary automation is called an agent. Before you do, look at which signals fire. Often one exception solves it.
- **`min_*_signals`**: do not set these to 1. One tool name or one oddity would then be enough for a finding.

The weights are in the code (`internal/engine/signals.go`, `internal/cloud/measure.go`) and not in the configuration. This keeps a score comparable between installations. If a weight is wrong, please open an issue with the numbers.

To try other settings on recorded events, use a second settings file and read the recording from its start:

```yaml
sources:
  - {type: native, file: events.jsonl, from_start: true}
sinks:
  - {type: jsonl, file: "-"}
```

## Exceptions for hosts

An exception hides a verdict. All fields that you give must match. At least one is needed, and so is a reason.

```yaml
engine:
  ignore:
    - reason: "Penetration test, ticket EXAMPLE-123"
      host: test-01
      user: pentest
      until: 2027-01-31T18:00:00Z

    - reason: "Nightly vulnerability scan"
      host: scanner-01
      root: '^/opt/scanner/bin/run-nightly( |$)'
```

| Field | Compared with | How |
|---|---|---|
| `host` | Host name | exact |
| `user` | User of the first process of the session | exact |
| `root` | Command line of the first process | RE2 expression, matches anywhere unless you anchor it |
| `image` | Container image | RE2 expression, as above |
| `until` | Time of the event | the exception ends here |

Rules of thumb:

- Always name the host. An exception for a user on all hosts also covers an attacker who has taken over that user.
- Give a planned test an end.
- Anchor expressions with `^` and `$`. Whoever starts a process chooses its command line.
- There is no way to ignore a tool by its name everywhere. That is on purpose.

## Exceptions for cloud credentials

```yaml
cloud:
  allow_principals:
    - reason: "Cloud posture scanner"
      pattern: 'arn:aws:sts::111122223333:assumed-role/posture-scanner/.*'
      signals: [cloud.service_breadth, cloud.permission_probe]
```

The expression must match the whole principal. Always list the signals. Without `signals`, the credential raises no verdict at all, and then nobody notices when it is stolen.

## Typical causes of noise

| What you see | Likely cause | What to do |
|---|---|---|
| `ai-agent-active` on laptops | Developers use a coding assistant | Expected. Turn the records off if you do not need them. See [privacy.md](privacy.md) |
| `ai-agent-active` on a build server | An assistant runs in the pipeline | Set `host_role: ci` |
| `agent.exec_chain` alone | Entry scripts of containers, or wrappers of a scheduler | Nothing. One signal does not decide |
| `offense.service_shell` with `java`, `node` or a Python server | An application that starts helper programs | Exception on host and `root` |
| `offense.secret_sweep` | Backup, configuration management, or a secret scanner | Exception on host and `root` |
| `offense.target_fanout` | Monitoring, service discovery, a crawler | Exception on host and `root` |
| `offense.capture_files` | Jobs that write numbered output files | Exception on host and `root` |
| `cloud.service_breadth` | Posture scanner, inventory, a Terraform plan | `allow_principals` with that signal |
| `offensive-activity` from a scanner host | Your own vulnerability scan | Exception on that host |

The simulator builds sessions for several of these cases, so the shipped values were tried against them. Your version may still look different.

## Values behind the signals

A strength grows between two numbers. Below the first one the signal is silent, and from the second one on it has full strength.

| Signal | Measured | From | Full |
|---|---|---|---|
| `agent.inline_shells` | Commands given by one controller, scaled by how different and how paced they are | 4 | 18 |
| `agent.think_gaps` | Uneven pauses of 0.8 s to 3 min between commands | 3 | 14 |
| `agent.retry_mutation` | Failed commands tried again with a change | 0 | 5 |
| `agent.output_shaping` | Commands that cut or label their own output | 0 | 6 |
| `agent.injected_exec` | Different commands injected into one container | 3 | 15 |
| `offense.tool_fanout` | Classes of tools | 1 (0.2) | 4 |
| `offense.tool_inventory` | Offensive tools that were looked for | 3 | 14 |
| `offense.secret_sweep` | Kinds of secret file | 1 (0.12) | 4 |
| `offense.service_shell` | Different commands under a service, or discovery programs among them | 1 | 9, or 5 |
| `offense.target_fanout` | Addresses, or ports on one address | 10, or 12 | 50, or 80 |
| `offense.capture_files` | Output files with random or numbered names | 1 | 9 |
| `offense.mailbox_shell` | Files that were run and removed by a loop | 1 | 4 |

## Volume at the SIEM

- Each session makes one record with an ID. The record is sent again, with a higher `revision`, when its severity changes or after `update_interval`. Group by `id` and keep the highest revision.
- `min_severity` on a sink decides what is sent. The default is `medium` for services that charge by volume and `informational` for local files.
- Set `spill_file` for each remote sink. Without it, verdicts that wait for a receiver are lost when the program stops.

## The rules for your SIEM

The rules in `compiled/` are independent of the settings above. Tune them in the SIEM, and start all rules that do not read verdicts in a test or tracking mode. The `false_positives` of each rule list known causes. If you change a rule for everybody, change the file in `detections/` and compile again. Do not edit the files in `compiled/`.
