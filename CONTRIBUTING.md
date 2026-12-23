# Contributing

Thank you for helping. Reports from real networks are worth as much as code. The most useful ones are a session that was missed, and an ordinary session that raised a verdict.

## Ways to help

- **A missed detection or a false alarm.** Use the issue forms. They ask for the numbers in the verdict.
- **Evidence.** How a framework starts commands, with a link to the line at a fixed commit.
- **A recording** of ordinary work that looks like an agent: a build, a deployment, a monitoring job. Remove personal and company data first.
- **A test on a real SIEM.** None of the generated rules has run on a real tenant yet. A note that a rule works, or why it does not, helps everybody.
- **Indicators** such as addresses and file names belong to [ThreatDefence](https://github.com/ThreatDefence/agentic-attack-detections). We import their list.

A weakness in Syscadence itself is not a normal issue. See [SECURITY.md](SECURITY.md).

## What we do not accept

- Exploit code, working attack payloads, or advice on how to avoid detection. Describe a gap in general terms, as in [docs/limitations.md](docs/limitations.md).
- Real credentials, and personal data or data of a victim.
- Code or rules under a licence that does not fit. Nothing from ARTEX or its forks (AGPL-3.0), from rules under the Elastic License, or from repositories without a licence. [docs/prior-art.md](docs/prior-art.md) has the details.

## Set up

You need Go in the version that `go.mod` names or a later one. The kernel programs also need Linux and clang 18. Everything else builds and tests on Linux, macOS and Windows.

```sh
make help      # list of targets
make check     # formatting, vet, tests and rule tests
make bpf       # kernel programs, Linux only
```

Without `make`, use `go vet ./...`, `go test ./...` and `go run ./cmd/syscadence validate`.

## Make a change

1. For anything larger than a fix, open an issue first.
2. Read [docs/design.md](docs/design.md), and [docs/extending.md](docs/extending.md) for the steps for a sensor, a sink, a rule language, a rule or a signal.
3. Write a test that fails without your change. For a detection, also add the ordinary case that must **not** match.
4. If you changed a rule or a backend, run `make compile` and commit the result.
5. If you changed a signal or a weight, run `make eval` before and after, and put both results into the pull request.
6. Run `make check`.

Keep pull requests small. One topic each is easier to review.

## Style

- Go code follows `gofmt` and `go vet`. Comments explain why, not what.
- Wrap errors with context. Never put a secret into an error or a log line.
- Text is plain and short. Say what was measured and how. Do not claim more than that.
- If something was not tested, write it down. "Not tested" is a good sentence.

## Use of AI assistants

You may use them. You are responsible for the result: read it, run it, and check every source it names. Invented field names are the most common mistake in detection rules, so please link the documentation page.

## Licence

Your contribution is under the Apache License 2.0, the same as the project. The programs in `bpf/` have their own licence statement, which [NOTICE](NOTICE) explains. Only submit what you have the right to submit.

Please follow the [Code of Conduct](CODE_OF_CONDUCT.md).
