# syntax=docker/dockerfile:1
#
# Build from the root of the repository:
#   docker build -f deploy/docker/Dockerfile -t syscadence .
#
# The image runs as an unprivileged user by default. That is enough for replay,
# compile, validate and for reading logs. The kernel sensor needs more; see
# deploy/docker/README.md.

# --- eBPF objects ---------------------------------------------------------
# The same compiler version as the workflow "kernel", so the bytes are the same.
FROM --platform=$BUILDPLATFORM ubuntu:26.04 AS bpf
RUN apt-get update \
 && apt-get install -y --no-install-recommends clang-18 llvm-18 libbpf-dev linux-libc-dev make \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY bpf/ bpf/
RUN make -C bpf OUT=/out

# --- program --------------------------------------------------------------
# Go cross-compiles, so this stage always runs on the build machine and no
# emulation is needed for the other architecture.
FROM --platform=$BUILDPLATFORM golang:1.27-trixie AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=bpf /out/ internal/sensor/objects/
ARG TARGETOS TARGETARCH
ARG VERSION=devel
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -buildvcs=false -ldflags "-s -w -X main.version=${VERSION}" \
    -o /out/syscadence ./cmd/syscadence

# --- image ----------------------------------------------------------------
# Distroless "static" holds CA certificates, time zones and a user file. It has
# no shell and no package manager.
FROM gcr.io/distroless/static-debian13:nonroot
LABEL org.opencontainers.image.title="Syscadence" \
      org.opencontainers.image.description="Detects intrusions run by autonomous AI agents" \
      org.opencontainers.image.source="https://github.com/theHabesa1/syscadence" \
      org.opencontainers.image.licenses="Apache-2.0"
COPY --from=build /out/syscadence /usr/bin/syscadence
COPY LICENSE NOTICE THIRD_PARTY_NOTICES.md /usr/share/doc/syscadence/
# 65532 is "nonroot" in the base image. The number lets Kubernetes check it.
USER 65532:65532
ENTRYPOINT ["/usr/bin/syscadence"]
CMD ["version"]
