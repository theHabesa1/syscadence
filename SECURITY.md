# Security policy

## Report a vulnerability

Report it in private through GitHub: open the [Security tab](https://github.com/theHabesa1/syscadence/security) of this repository and choose **Report a vulnerability**. Please do not open a public issue for it.

Useful to include:

- the version (`syscadence version`) or commit,
- what an attacker needs and what they gain,
- the smallest input or configuration that shows it, with made-up data.

Do not send real credentials, personal data, customer logs or live malware. Use documentation addresses such as `192.0.2.1` and `example.com`.

This is a volunteer project. There is no guaranteed response time and no bounty. We will tell you whether we can reproduce the problem, agree on a disclosure date with you, and credit you in the advisory if you want that.

## What counts

Sensor input is written by attackers, and the program runs with high privileges. These are vulnerabilities:

- input from a log, a command line or a process that crashes the program, uses memory without a limit or runs code,
- a way to write to a file or reach an address that the configuration does not name,
- a credential in a verdict or log line in a form that `internal/redact` claims to mask,
- a way for a local user without privileges to stop or blind the sensor, if it is not already listed in [docs/limitations.md](docs/limitations.md),
- a deployment file that gives more access than its comments say.

These are normal issues. Please use the issue forms:

- an attack that raises no alert, or a benign session that does,
- a way to avoid one signal. Every signal can be avoided. [docs/limitations.md](docs/limitations.md) explains how in general terms.

If a missed detection describes an incident that is still going on, or an attack on someone else, use the private report instead of an issue.

## Supported versions

Only the latest release gets fixes. There is no stable release yet.

## Verify a release

Release files have a checksum list, a software bill of materials and a build provenance attestation:

```sh
sha256sum --check --ignore-missing SHA256SUMS
gh attestation verify <file> --repo theHabesa1/syscadence
```
