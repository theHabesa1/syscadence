# Emulator for live tests

These scripts create the process pattern of an agent session on a Linux machine
that runs the Syscadence sensor. They test the whole path from the kernel to a
verdict. They need bash and the usual base tools. They do not need root.

- `agent-session.sh` plays an attack agent.
- `benign-session.sh` plays a coding agent at ordinary work. It has the same
  shells, pipes and pauses, but no security tools.

```
bash scripts/emulate/agent-session.sh
bash scripts/emulate/benign-session.sh
```

One round of `agent-session.sh` takes about 100 seconds. 75 of them are pauses.
`--pace 0` removes the pauses. That is useful to check the script. It also
removes the timing that a sensor looks at.

## What the scripts do

- They create one directory below `$TMPDIR` or `/tmp`. All files live there.
- They write stand-ins into it that are named like scanners (`nmap`, `nuclei` and
  others) or like a build tool (`go`). A stand-in is a short shell script. It
  sleeps and prints a line of text.
- They start each command in a new `sh -c`, with `/dev/null` as input and a pipe
  as output. Between two commands they wait for 2 to 19 seconds.
- `agent-session.sh` reads decoy files that it wrote itself: `.env`,
  `~/.ssh/id_rsa` and `~/.aws/credentials`. `HOME` points into the directory, so
  your own files are not touched. The access key in the decoy is the example key
  from the AWS documentation.
- They delete the directory when they end, also after Ctrl-C. `--keep` leaves it.

## What the scripts do not do

- They contain no attack tools. Before it starts, each script checks that every
  stand-in name leads to its stand-in, and stops if it does not.
- They send nothing to the network. With `--listener PORT` they connect to
  `127.0.0.1:PORT`. You start that listener yourself, for example with
  `python3 -m http.server --bind 127.0.0.1 8088`.

## Limits

- No model takes part, so there is no connection to a model provider.
- The stand-ins are shell scripts. The kernel reports `/bin/sh` as their
  executable, and the tool name as script path and process name. Compiled tools
  such as the real `nmap` look different.
- The pauses are a fixed list, and every run has the same commands.
- A session that is started from a terminal has that terminal above it in the
  process tree. To test without one, start the script with
  `setsid bash scripts/emulate/agent-session.sh < /dev/null > session.log 2>&1`.
- An alert for `agent-session.sh` shows that the sensor and the engine work
  together. It says nothing about the detection rate for real agents.

The scripts were run with `--pace 0` in Git Bash on Windows. They have not been
run on Linux with the sensor yet.
