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

# Use scratch image as finally tiny container
FROM scratch

COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=builder /dist/main /

# Run as a numeric non-root user (scratch has no /etc/passwd). A non-root
# process gets no effective capabilities, so cap_add NET_BIND_SERVICE does not
# let it bind ports below 1024: listen on high ports in the container and
# publish them on the low host ports. Bind-mounted
# directories it writes (logs, state) must be writable by this uid.
USER 65532:65532

ENTRYPOINT ["/main", "run"]
