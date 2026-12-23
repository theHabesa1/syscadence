# Tetragon

Use this folder when Tetragon already runs on your hosts and you do not want a second kernel sensor. Written for Tetragon v1.8.0.

Process start and exit come from Tetragon itself. The policies add the rest.

| File | What it adds | Cost |
|---|---|---|
| `values.yaml` | Helm values: user, namespaces, ancestors, marker variables, host events | More bytes per event |
| `syscadence-network.yaml` | Outbound connections | One event per connect |
| `syscadence-process.yaml` | setsid, setuid chmod, TERM and KILL, `oom_score_adj` | Low |
| `syscadence-landlock.yaml` | A process sandboxes itself. Kernel 5.13 or later | Close to zero |
| `syscadence-secrets-1.yaml`, `-2.yaml` | Opens of credential files | A filter on every open, few events |
| `syscadence-dropdir.yaml` | Files created and deleted in shared directories | Highest. Not for build hosts |

## Install on Kubernetes

```sh
helm upgrade --install tetragon cilium/tetragon --version 1.8.0 -n kube-system -f values.yaml
kubectl apply -f syscadence-network.yaml -f syscadence-process.yaml -f syscadence-landlock.yaml \
  -f syscadence-secrets-1.yaml -f syscadence-secrets-2.yaml
kubectl get tracingpolicies
```

The chart drops events of the host and of `kube-system` by default. `values.yaml` turns that off, because an intruder on a node is a host process.

## Install on a single host

```sh
sudo cp syscadence-*.yaml /etc/tetragon/tetragon.tp.d/
echo true | sudo tee /etc/tetragon/tetragon.conf.d/enable-process-cred
echo base,kprobe,tracepoint | sudo tee /etc/tetragon/tetragon.conf.d/enable-ancestors
sudo systemctl restart tetragon
sudo tetra tracingpolicy list
```

Every policy should be listed as enabled. A policy with a kernel function that your kernel does not have fails to load. Remove that file or the hook in it.

## Read the output

```sh
sudo syscadence run --input tetragon --file /var/log/tetragon/tetragon.log
kubectl logs -n kube-system -l app.kubernetes.io/name=tetragon -c export-stdout -f | syscadence run --input tetragon --file -
```

Or in the file given to `syscadence run --config`:

```yaml
sources:
  - {type: tetragon, file: /var/log/tetragon/tetragon.log}
```

`kubectl logs` with a label prints events of several nodes. They stay apart by `node_name`.

## Known blind spots

- **Standard streams and terminal.** Tetragon does not export what file descriptors 0 to 2 are, nor whether there is a terminal. `offense.socket_shell` and `agent.captured_stdio` cannot fire on this source. Use the Syscadence sensor or Falco for them.
- **Argument borders.** Tetragon joins the arguments into one string and does not escape quotes. The text after `sh -c` is kept as one element. The split is a guess when an argument has unbalanced quotes. `argv[0]` is not exported. The program path stands in for it, so a BusyBox applet shows up as `busybox`.
- **Reads of `/proc` of many processes.** No policy counts them. `agent.proc_sweep` does not fire. An event per open would be too much.
- **`unlink(2)`.** Only `unlinkat(2)` is hooked. Python uses the older call on amd64.
- **`sendto` without connect, and raw sockets.** Port scanners that build their own packets show no connections.
- **Files opened through io_uring** were not tested.
- **Rate limits.** With `exportRateLimit` set, Tetragon drops events and the timing signals become wrong.

## What was checked

The decoder is tested with synthetic records built from the v1.8.0 protobuf definitions. A test checks that every hook in these policies is known to the decoder and stays within the selector limits. The policies have not been loaded on a kernel, and the costs in the table are estimates.
