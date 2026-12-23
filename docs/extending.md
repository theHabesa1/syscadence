# Extending Syscadence

How to add an input, an output, a rule language, a rule or a signal. Read [design.md](design.md) first for the overall picture.

```
source.Decoder -> event.Event -> engine or cloud -> verdict.Verdict -> sink.Sink
detections/*.yaml -> rules.Rule -> rules.Backend -> compiled/<target>/
```

The types in the middle (`event.Event`, `verdict.Verdict`, `rules.Rule`) are contracts. Many packages depend on them. Open an issue before you change one.

## Rules for all code

- **Input is written by attackers.** A decoder must not panic, must limit memory and depth, and must never use a string from an event as a file path or a command.
- **Unknown is not "no".** If a sensor cannot see something, leave the field out (`nil` or empty). A guessed `false` makes a signal wrong without anybody noticing.
- **Never collect** whole environments, file contents or request bodies.
- **No secret in a log line, an error message or a test.** Use documentation addresses (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `example.com`).
- **Confirm field names** in the documentation of the product, and link the page in a comment. If a page does not say it, write that down.
- The standard library is preferred. A new dependency needs a reason.

## Add a sensor format

A format that writes lines of text needs a decoder in `internal/source/<name>/`:

```go
type Decoder interface {
	Decode(line []byte) ([]event.Event, error)
	Flush() []event.Event
}
```

1. Write `New` and the two methods. `Decode` returns `nil, nil` for a record that is of no interest, and an error for a broken one. The reader reports the error and goes on with the next line. A line can have up to 4 MiB.
2. Set `Sensor`, `Time`, `Host` and `Kind`, and fill what the source knows. `Event.Validate` says what is required. Use the time in the record and not the current time.
3. If one record becomes complete only through several lines, as with auditd, hold the parts in a map with a size limit and return the rest from `Flush`.
4. Give the process its start time if the source has one. Process IDs are reused, and the start time keeps two processes apart.
5. Add the name to `FileInputs` in `internal/config/config.go` and to the switch in `cmd/syscadence`.
6. Add a directory in `deploy/<name>/` with the setup of the sensor and a table of what it cannot see.

Tests it needs: one record of each kind from the documentation, broken input, an oversized field, and a fuzz target `FuzzDecode`.

A sensor that is not a file, such as the kernel sensor in `internal/sensor`, calls the pipeline directly with events. Look at how `cmd/syscadence` starts it.

## Add a sink

```go
type Sink interface {
	Name() string
	Send(ctx context.Context, batch []verdict.Verdict) error
}
```

1. Write the sink in `internal/sink/<name>.go`. `Send` can be called again with the same batch. Keep `id` and `revision` in the record so that the receiver can drop duplicates.
2. Do not write your own retry loop. `Queue` wraps every sink, waits, tries again and keeps verdicts on disk. Return an error that says whether another try can help. The existing HTTP sinks show how.
3. Add a line to `sinkTypes` in `internal/sink/config.go` with the fields it uses. Unknown and unused fields are errors. Set `paid` if the receiver charges by volume.
4. A secret comes from an environment variable. The setting holds the **name** of the variable and ends in `_env`.
5. Respect the size limits of the receiver and split batches when needed.

Tests it needs, all against `httptest`: the exact request, a temporary error, a permanent error, a rate limit, a batch that is too large, and a check that no error text holds the secret.

Then add an example to `deploy/systemd/config.yaml`. A test in that directory reads it with every option turned on.

## Add a rule language

A backend turns the rules in `detections/` into files for one SIEM:

```go
type Backend interface {
	Name() string
	Query(r *Rule) (string, error)
	Bundle(rs []*Rule) ([]Artifact, error)
}
```

1. Create `internal/rules/<target>/`. Map every canonical field in `rules.Fields` to a field of the product, for each source.
2. If the language cannot express a rule, return an error that wraps `rules.ErrUnsupported` and says why. **Never write a weaker rule.** The reason appears in `docs/coverage.md`.
3. Escape every value for the language. Test quotes, backslashes, line breaks and wildcards.
4. Comparisons ignore case, and expressions use RE2. Check what the product does.
5. `Bundle` returns the files that a user deploys. The output must be the same in every run, so sort everything that comes from a map.
6. Add the backend to `compile` in `cmd/syscadence`.

Tests it needs: each operator, thresholds with and without `distinct`, the escaping, all shipped rules, and the validator of the vendor if one exists that runs offline.

## Add a detection rule

Put a YAML file into `detections/<source>/`. Copy an existing one, for example `detections/process/tool_lookup_burst.yaml`.

- `id` is a new UUID. It is never used for another rule.
- `match` uses only the fields listed in `rules.Fields`. Lists of names belong in `internal/catalog/catalog.yaml` and are used with `catalog:`.
- `description` says what is seen and why it matters. `false_positives` must be honest.
- `references` link to the evidence, with a commit in the link.
- `tests` needs at least one case that matches and one realistic case that does not.

Then run:

```sh
make validate
make compile
```

`make compile` writes `compiled/` and `docs/coverage.md` again. Commit both together with the rule. CI fails when they differ.

Check the licence of everything you take a rule from. [prior-art.md](prior-art.md) has the rules for that.

## Add a signal

A signal is worth adding when it is a consequence of how agents work, and when it costs an attacker something to avoid it. A new file name is not a signal. It belongs in `frameworks` in the catalogue, or in the list of ThreatDefence.

1. Collect the evidence and add it to [research.md](research.md) with file, line and commit, or with a link.
2. Add the ID, axis, weight and techniques to `specs` in `internal/engine/signals.go` or `internal/cloud/measure.go`.
3. Measure it from the state of the session. Use `score.Ramp`, so that a value just above a limit counts for less than an extreme one.
4. Keep the weight below the threshold of its axis, unless you can explain why not. One signal must not decide alone.
5. If all it adds is another look at the same fact, raise the strength of the existing signal. Two signals for one fact count twice.
6. Write **two** traces in `internal/simulate`: an attack in which it fires, and ordinary work that looks similar and in which it stays silent. The second one is the harder and the more useful one.
7. Run `make eval` before and after, and put both results into the pull request.
8. Update the tables in `design.md`, [attack-mapping.md](attack-mapping.md), [tuning.md](tuning.md) and, if it can be avoided easily, [limitations.md](limitations.md).

## Update the imported indicators

```sh
go run ./internal/feeds/cmd/update -commit <40 hex digits>
```

The program loads the list and the licence of ThreatDefence at that commit, checks both, and writes `feeds/threatdefence/`. It refuses a list that the loader cannot read. Read the difference before you commit it.
