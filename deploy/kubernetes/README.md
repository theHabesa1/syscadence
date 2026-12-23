# Kubernetes

One sensor pod on each Linux node. It watches every container on the node and the node itself.

```sh
kubectl apply -k deploy/kubernetes
kubectl -n syscadence rollout status daemonset/syscadence
kubectl -n syscadence logs -l app.kubernetes.io/name=syscadence --tail=20
```

Before you apply it:

1. Set the image in `daemonset.yaml`. There is no published release yet.
2. Set `host_role` and the sinks in `configmap.yaml`.
3. Put secrets in the Secret `syscadence-sinks`, never in the ConfigMap.

Pods do not notice a changed ConfigMap. Run `kubectl -n syscadence rollout restart daemonset/syscadence` after a change.

## Requirements

- Linux 5.8 or later with BTF on the nodes, amd64 or arm64.
- Kubernetes 1.30 or later. Older versions do not know `appArmorProfile`; the comment there says what to use instead.
- The right to create pods with `hostPID`, `hostNetwork`, `hostPath` and added capabilities.

## Where it does not run

| Platform | Reason | What to use |
|---|---|---|
| EKS on Fargate | [No DaemonSets and no privileged pods](https://docs.aws.amazon.com/eks/latest/userguide/fargate.html) | CloudTrail with `deploy/aws` |
| Clusters that forbid host access, such as GKE Autopilot in its default mode | The pod is refused. Not tested | Audit logs with `deploy/gcp` |
| Pods in gVisor or in a virtual machine (Kata) | The sensor runs, but their processes do not call this kernel | A sensor inside the sandbox |

## What it is allowed to do

The pod is not privileged. It has four capabilities, sees the processes of the node, and mounts two host paths read-only. It has no rights in the Kubernetes API and mounts no token. That is still a lot: `SYS_PTRACE` together with `hostPID` allows a process to inspect every other process on the node. Protect the namespace like `kube-system`, and pin the image by digest.

## State of testing

The CI job `kubernetes` sends these files to a real API server, which checks each field. They have not run in a cluster with real workloads. The memory and CPU values are guesses.
