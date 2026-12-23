## What and why

<!-- One or two sentences. Link the issue if there is one. -->

## How it was checked

<!-- What you ran and what came out. "Not tested on a real tenant" is a good answer when it is true. -->

## Checklist

- [ ] `make check` passes.
- [ ] After a change in `detections/` or in a compiler, I ran `make compile` and committed the result.
- [ ] A new or changed signal has a test with normal activity that it stays quiet on, and not only an attack that it catches.
- [ ] A claim about a tool has a link to a commit, a file and line, or a public report.
- [ ] No code from ARTEX or its forks, from Elastic's rules or from a project without a licence.
- [ ] No exploit code, real credentials, personal data or real addresses. Examples use `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` and `example.com`.
- [ ] Weights, thresholds and documentation say the same thing.
