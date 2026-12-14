# syntax=docker/dockerfile:1.7
FROM golang:1.27.5-trixie@sha256:0927a69e8e51ee2a7c8a9eebd81faf0dc9b363f3192a7e84f8c9b41635565f3c AS builder

WORKDIR /build

# CGO is off: the binary is fully static and runs on distroless "static". With
# cgo disabled Go uses its pure-Go DNS resolver, which reads /etc/resolv.conf
# (search domains, ndots) and /etc/hosts but ignores nsswitch.conf.
ENV GIT_TERMINAL_PROMPT=0 \
    CGO_ENABLED=0 \
    GOPRIVATE=github.com/NeuralTrust/*

RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
        git \
    && rm -rf /var/lib/apt/lists/*

COPY go.mod go.sum ./
COPY pkg/metrics/go.mod ./pkg/metrics/go.mod

# GH_TOKEN enables fetching the private nerauth module. It arrives as a BuildKit
# secret and lives only in this RUN's environment, so it never lands in a layer.
RUN --mount=type=secret,id=GH_TOKEN \
    if [ -s /run/secrets/GH_TOKEN ]; then \
      export GIT_CONFIG_COUNT=1 \
             GIT_CONFIG_KEY_0="url.https://x-access-token:$(cat /run/secrets/GH_TOKEN)@github.com/.insteadOf" \
             GIT_CONFIG_VALUE_0="https://github.com/"; \
    fi && \
    go mod download

COPY . .

RUN go mod verify

ARG VERSION=0.0.0-dev
ARG COMMIT=unknown
ARG BUILD_DATE=unknown
ARG MODULE=github.com/NeuralTrust/TrustGate

RUN go build \
    -trimpath \
    -ldflags "-s -w \
        -X ${MODULE}/pkg/version.Version=${VERSION} \
        -X ${MODULE}/pkg/version.Commit=${COMMIT} \
        -X ${MODULE}/pkg/version.BuildDate=${BUILD_DATE}" \
    -o /out/trustgate \
    ./cmd/trustgate

# "static" has no libc or loader, so a dependency that pulls cgo back in must
# fail here, not when the pod starts.
RUN if readelf -d /out/trustgate | grep -q NEEDED; then \
        echo "trustgate must be statically linked (CGO_ENABLED=0), readelf found NEEDED entries:" >&2; \
        readelf -d /out/trustgate >&2; \
        exit 1; \
    fi

# --- Runtime stage ---------------------------------------------------------
# distroless "static": CA certificates, tzdata and the nonroot user, no libc.
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5 AS runtime

WORKDIR /app

COPY --from=builder /out/trustgate /app/trustgate

# Admin (8080) and Proxy (8081).
EXPOSE 8080 8081

USER nonroot:nonroot

# Override with `docker run <image> admin` (or set `args: ["admin"]` in
# the k8s manifest) to run the admin server in this container instead.
ENTRYPOINT ["/app/trustgate"]
CMD ["proxy"]
