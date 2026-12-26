# Image of the disposable detonation sandbox. It EXECUTES the file it is given:
# start it only through a wrapper, on the sandbox runtime you configure.
#
#   docker build -f detonation/sandbox.Dockerfile -t detonation-sandbox .
#
# sandbox.Dockerfile.dockerignore limits the build context to the agent.

FROM golang:1.26.12-alpine3.25@sha256:4d2cf55d41880773be5cf6ad35fbdd53d3555d44e476a7892594482eac973bbe AS agent

WORKDIR /build
COPY . .
# The agent uses only the standard library, so nothing is downloaded.
RUN CGO_ENABLED=0 GOPROXY=off GOTOOLCHAIN=local \
    go build -trimpath -ldflags="-s -w" -o /detonation-agent ./cmd/detonation-agent

# A root file system with the interpreters and nothing to install more with. The
# package database stays, because scanners need it.
FROM alpine:3.25.1@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e AS rootfs

RUN mkdir -p /rootfs/etc/apk \
    && cp -r /etc/apk/keys /etc/apk/repositories /rootfs/etc/apk/ \
    && apk add --root /rootfs --initdb --no-cache \
        alpine-baselayout alpine-release busybox busybox-binsh perl python3 \
    && rm -rf /rootfs/var/cache/apk /rootfs/lib/apk/cache /rootfs/etc/apk/cache \
    && mkdir -p /rootfs/input /rootfs/output \
    && : > /rootfs/input/sample

FROM scratch

LABEL org.opencontainers.image.source="https://github.com/harperaa/gideon" \
      org.opencontainers.image.description="Disposable sandbox of gideon detonate. Executes malware: run it only through the wrapper."

COPY --from=rootfs /rootfs /
COPY --from=agent /detonation-agent /detonation-agent

# The wrapper sets the user of the job. This one applies when nothing does.
USER 65532:65532
WORKDIR /

# Input /input/sample, output /output and scratch /tmp are the defaults of the
# agent.
ENTRYPOINT ["/detonation-agent", "--sandboxed"]
