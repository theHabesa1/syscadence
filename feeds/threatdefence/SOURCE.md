# Source of indicators.csv

This file is written by `internal/feeds/cmd/update`. Do not edit it or the list by hand.

| | |
|---|---|
| Repository | <https://github.com/ThreatDefence/agentic-attack-detections> |
| File | `iocs/indicators.csv` |
| Commit | `2200180bcb1874b16d3c5dfe8f8a11c09fb43d5d` |
| Imported on | 2026-12-23 |
| Newest report in the list | 2026-12-15 |
| Licence | MIT, Copyright (c) 2026 ThreatDefence Pty Ltd and contributors. The full text is in THIRD_PARTY_NOTICES.md |
| SHA-256 | `049117884f50d59d8ed35928e825253c5311eeb12b5f979fe28fd4fa72c1ec4e` |
| Rows | 2017 |

| Type | Rows |
|---|---|
| `account_name` | 8 |
| `docker_image` | 65 |
| `domain` | 90 |
| `favicon_mmh3` | 37 |
| `file_name` | 126 |
| `file_path` | 188 |
| `http_header` | 31 |
| `ipv4` | 283 |
| `ipv6` | 1 |
| `md5` | 20 |
| `port` | 39 |
| `sha256` | 49 |
| `string` | 740 |
| `uri_string` | 97 |
| `url` | 58 |
| `user_agent` | 185 |

The copy is complete and unchanged. Each row names who reported it in the columns `source` and `source_url`. The list has no field that limits redistribution.

How Syscadence uses it:

- Only the types `ipv4`, `ipv6`, `domain` and `user_agent` are matched. The other rows are checked and counted.
- An address stops matching after its `review_by` date. An address without one stops 180 days after it was reported.
- The confidence is shown as published. Entries of low confidence never label a session, because the source uses that level for services that everybody uses, such as model providers.
- A match supports other evidence and names a framework. It never raises an alert alone.

To update, choose a commit, run `go run ./internal/feeds/cmd/update -commit <id>`, and read the difference before you commit it.
