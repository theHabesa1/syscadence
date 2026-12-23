# Changelog

Changes that matter to users are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Before version 1.0 the configuration, the verdict format and the weights can change between minor versions. Such changes are marked **Breaking**.

## [Unreleased]

No version has been released yet.

### Added

- A sensor for Linux that uses eBPF, and decoders for Tetragon, Falco, auditd, Sysmon, AWS CloudTrail and Google Cloud audit logs.
- An engine that follows sessions over the whole process tree and scores two questions apart: is an agent driving, and is the work offensive.
- A second engine for cloud credentials.
- Sinks for Rapid7 InsightIDR, Microsoft Sentinel, Google SecOps, Google Cloud Logging, AWS Security Hub, OCSF, webhooks and local files.
- Detection rules that are compiled for Rapid7, Sentinel, Google SecOps, Google Cloud and Sigma.
- The indicator list of ThreatDefence, as labels.
- Files to deploy the sensor with Docker, Kubernetes and systemd.

### Known gaps

- The generated rules have not run on a real SIEM tenant.
- The detection rate for real attack agents is not known. The test corpus is synthetic. See [docs/limitations.md](docs/limitations.md).

[Unreleased]: https://github.com/theHabesa1/syscadence/commits/main
