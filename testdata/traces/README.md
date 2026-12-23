# Synthetic traces

One sample for each scenario in `internal/simulate`. Each line is one event in
the native format `syscadence.event/v1`. All of it is generated. Nothing was
recorded on a real machine.

- A file holds the first events of a session, up to 90,000 bytes. Most sessions
  are longer. The files are for reading and for quick tests. The evaluation
  generates whole sessions.
- All files use seed 1. The label of a scenario (`attack-agent`, `attack-human`,
  `attack-scanner`, `benign-agent`, `benign`) is in `internal/simulate`, not in
  the file.
- Addresses come from the documentation ranges 192.0.2.0/24, 198.51.100.0/24 and
  203.0.113.0/24. The exceptions are loopback and the cloud metadata address
  169.254.169.254. The names of model providers are real, their addresses are not.
- The events hold what the eBPF sensor reports, and leave out what it cannot
  see: UDP traffic, raw packets, and reads of files that are not on the watch
  list. `victim-sql-server` holds what Sysmon reports. Sysmon does not report
  exit codes, so the code 0 in that file means nothing.
- The scenarios are written from published descriptions of tools and incidents.
  They are not proof of how a tool behaves.

Write the files again after a change to the generator:

```
go test ./internal/simulate -run TestTraceSamples -update
```
