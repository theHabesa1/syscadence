# Compiled eBPF objects

`internal/sensor` embeds this directory. The sensor needs one file for each
architecture:

- `syscadence.amd64.o`
- `syscadence.arm64.o`

Both come from `bpf/syscadence.bpf.c`. Without them the program still compiles,
and `syscadence run` with the `ebpf` source stops with an error that says so. All
other sources work.

There are two ways to get them:

1. On Linux with clang 18: `make -C bpf`.
2. From CI: download the artifact `bpf-objects` of a run of the workflow
   `kernel` and put the files here.

Build `syscadence` again afterwards. If you commit the objects, the workflow
checks that they match the source.
