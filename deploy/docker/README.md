# Container image

Releases are published as `ghcr.io/thehabesa1/syscadence:<version>` for amd64 and arm64. Until the first release, build the image yourself:

```sh
docker build -f deploy/docker/Dockerfile -t syscadence .
```

The build needs BuildKit, which current versions of Docker use by default.

## Read a recording

The image runs as user 65532 without any capability. It needs no network for this:

```sh
docker run --rm --network none --read-only --cap-drop ALL \
  -v "$PWD/trace.jsonl:/trace.jsonl:ro" \
  syscadence replay --file /trace.jsonl
```

## Run the kernel sensor

```sh
docker run -d --name syscadence --restart unless-stopped \
  --user 0 --pid host --network host --read-only \
  --cap-drop ALL \
  --cap-add BPF --cap-add PERFMON --cap-add SYS_PTRACE --cap-add DAC_READ_SEARCH \
  --security-opt no-new-privileges --security-opt apparmor=unconfined \
  -v /sys/kernel/tracing:/sys/kernel/tracing:ro \
  -v /etc/machine-id:/etc/machine-id:ro \
  -v /etc/syscadence:/etc/syscadence:ro \
  -v syscadence-state:/var/lib/syscadence \
  syscadence run --config /etc/syscadence/config.yaml
```

What each part is for:

| Option | Reason |
|---|---|
| `--user 0` | Docker gives added capabilities to root only. With all others dropped, this is not the usual root |
| `--pid host` | The kernel reports process numbers of the host. Without it the sensor cannot look them up |
| `--network host` | The sensor reports the name of the host. In its own network namespace it would report the container ID. It opens no port |
| `BPF`, `PERFMON` | Load the programs and attach them |
| `SYS_PTRACE` | Read the environment markers and the program path of processes of other users |
| `DAC_READ_SEARCH` | Read files under `/proc` that belong to other users |
| `apparmor=unconfined` | The default AppArmor profile of Docker does not allow a container to inspect processes outside of its profile |
| `/sys/kernel/tracing` | Look up the numbers of the system-call hooks. Without it there are no file events |
| `/etc/machine-id` | A stable ID for the host |

Linux 5.8 to 5.10 also need `--cap-add SYS_RESOURCE`, to raise the limit for locked memory. `--privileged` is not needed.

These options follow from the source code of the sensor and of its loader library, and from the default seccomp profile of Docker, which allows `bpf` and `perf_event_open` to containers with these two capabilities. The command as a whole has not been run yet. If a hook does not attach, the sensor logs it.
