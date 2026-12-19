# OpenGuard observer image: runs an untrusted binary with network tools
# replaced by the og-observe recording shim, under strace where available.
# One Dockerfile for every Linux test environment: the engine passes
# BASE_IMAGE (pinned by digest, see internal/pipeline/env.go) and builds the
# context with the og-observe source in shim/. Always run with
# --network none, all capabilities dropped and a read-only root filesystem.
ARG BASE_IMAGE
FROM golang:1.27.1-bookworm@sha256:8d48e12ec56735e9358640898b9d9b9fcca110612ed8a5567438c0a1baa24e66 AS shim
WORKDIR /src
COPY shim/ ./
RUN CGO_ENABLED=0 GOFLAGS=-mod=mod go build -trimpath -ldflags=-buildid= -o /og-observe .

FROM ${BASE_IMAGE}
COPY install-tools.sh /tmp/install-tools.sh
RUN sh /tmp/install-tools.sh && rm /tmp/install-tools.sh
COPY --from=shim /og-observe /opt/og/og-observe
RUN mkdir -p /opt/og/shims \
 && for t in curl wget ssh scp sftp nc ncat telnet git; do ln -s ../og-observe /opt/og/shims/$t; done
