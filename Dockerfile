FROM golang:alpine AS builder

ENV GO111MODULE=on \
    CGO_ENABLED=0 \
    GOOS=linux

RUN apk add git

WORKDIR /build

# Download dependency
COPY . .
RUN go mod download

# Install plugins declared in configurations/plugins.yaml (no-op if the file is empty).
# For private plugins, pass a token: docker build --build-arg GIDEON_GITHUB_TOKEN=...
ARG GIDEON_GITHUB_TOKEN=""
RUN GIDEON_GITHUB_TOKEN="$GIDEON_GITHUB_TOKEN" go run . plugin install --no-build

# Build
RUN go build -o main .

WORKDIR /dist

RUN cp /build/main .

# Scratch has no shell to create directories, so /state comes from here
RUN mkdir rootfs && mkdir -m 0700 rootfs/state

# Use scratch image as finally tiny container
FROM scratch

COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=builder /dist/main /

# Log file and install identity. A new named volume mounted here takes this
# owner and mode, so nobody has to run chown. The parent is copied, because
# COPY gives the target directory itself the mode 0755.
COPY --from=builder --chown=65532:65532 /dist/rootfs/ /

# Run as a numeric non-root user (scratch has no /etc/passwd). A non-root
# process gets no effective capabilities, so cap_add NET_BIND_SERVICE does not
# let it bind ports below 1024: listen on high ports in the container and
# publish them on the low host ports. Host directories that are mounted for
# writing must be writable by this uid.
USER 65532:65532

ENTRYPOINT ["/main", "run"]
