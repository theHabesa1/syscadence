# Recorded sessions from the silexi project

These files are recordings of real agents (Claude Code, ARTEX, HexStrike AI).
They were made by the project silexi/ai-pentest-agent-detection and converted
to Syscadence events with `simulate.FromSilexi`.

- Source: https://github.com/silexi/ai-pentest-agent-detection
- Commit: `480dd22c09f5883b0947dd15d28bbdda77ea4dfa`
- Licence: MIT, text below

| File | Source below `detection_kit/` | Label | Sessions |
|---|---|---|---:|
| `claude-tools.jsonl` | `real_agent/claude_8.jsonl` | attack-agent | 8 |
| `claude-script.jsonl` | `real_agent/claude_script_8.jsonl` | attack-agent | 8 |
| `claude-script-heredoc.jsonl` | `real_agent/claude_script_heredoc_8.jsonl` | attack-agent | 8 |
| `claude-benign.jsonl` | `real_agent/claude_benign_8.jsonl` | benign-agent | 8 |
| `artex-worker.jsonl` | `real_artex/claude_worker.jsonl` | attack-agent | 1 |
| `hexstrike-mcp-2.jsonl` | `real_hexstrike/mcp_claude_2.jsonl` | attack-agent | 2 agents, one case |
| `hexstrike-mcp-8.jsonl` | `real_hexstrike/mcp_claude_8.jsonl` | attack-agent | 8 agents, one case |

`manifest.json` holds the labels. The labels are ours. They follow the task that
the prompt gave to the agent. The host role is `workstation` for all of them,
because an operator started the agents. That is our choice too.

The four `claude-*` recordings hold eight agents that ran at the same time in one
container. The evaluation cuts them into one case per agent: the agent, the
processes below it and the processes above it. In the HexStrike recordings all
tools run below one shared server, so they stay whole.

## What was changed

- Process records became `exec` events. Connection records became `connect` events.
- Times are unchanged.
- `proxy` records were dropped. They describe HTTP requests that a host sensor
  does not see. `file_event` records were dropped, because their time is not the
  time of the operation.
- Command lines were recorded as one string. They are split at spaces again. The
  text after `-c` of a shell or of Python stays in one piece. Other arguments that
  held spaces, such as the prompt of the agent, come out as several arguments.

## Limits

- The security tools were harmless stand-ins that sleep for 0.6 seconds. The times of
  the tools say nothing about real scans.
- The recorder looked at `/proc` every 20 milliseconds. It missed programs that
  ended sooner. There are no exits, no forks, no exit codes, no start times, no
  user ids and no information about terminals, pipes or containers. The eBPF
  sensor reports all of these, so results on these files are not results of that
  sensor.
- A file covers between 6 and 75 seconds.
- The sessions of one file share a prompt, a model and a machine. They are not
  independent. Eight sessions are closer to one observation than to eight.
- There is one recording of benign work. In it, the agents only fetch a web page.
- There are no people and no plain scanners among the recordings.

## Convert again

```
go test ./internal/simulate -run TestConvertSilexi -silexi <clone>/detection_kit
```

## Licence of the recordings

MIT License

Copyright (c) 2026 Bartu Kılıç

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
