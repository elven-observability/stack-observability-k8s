# Minimal Elven Collector: explicitly supported upstream components and discovery.
ARG GO_IMAGE=docker.io/library/golang:1.27.5-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f
ARG UPSTREAM_IMAGE=docker.io/otel/opentelemetry-collector-contrib:0.165.0@sha256:e40d61f10c9a617cca1ffd1be4d7e2b3a4b0f0001798ff07e58cabe82e618cea
FROM --platform=$BUILDPLATFORM ${GO_IMAGE} AS build
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=1.0.1-dev
ARG SOURCE_DATE_EPOCH
ENV CGO_ENABLED=0 GOMAXPROCS=2 GOGC=50 GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org GOTOOLCHAIN=local GOTELEMETRY=off
WORKDIR /src
COPY images/collector/builder-config.yaml images/collector/license-bundle.go images/collector/license-bundle_test.go /src/
COPY images/licenses/APACHE-2.0.txt /src/LICENSE
COPY processor/elvenprivacyprocessor /src/elvenprivacyprocessor/
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    go test /src/license-bundle.go /src/license-bundle_test.go && \
    cd /src/elvenprivacyprocessor && go mod verify && go test ./... && \
    cd /src && go install go.opentelemetry.io/collector/cmd/builder@v0.165.0 && \
    sed "s/^  version:.*/  version: ${VERSION#v}/" builder-config.yaml > build.yaml && \
    /go/bin/builder --config=/src/build.yaml --skip-compilation && \
    cp /src/LICENSE /src/_build/LICENSE && \
    cd /src/_build && go mod verify && \
    GOOS=${TARGETOS} GOARCH=${TARGETARCH} go list -deps . > /tmp/elven-collector-imports && \
    grep -Fx 'github.com/prometheus/prometheus/discovery/kubernetes' /tmp/elven-collector-imports && \
    grep -Fx 'github.com/prometheus/prometheus/discovery/file' /tmp/elven-collector-imports && \
    grep -Fx 'github.com/prometheus/prometheus/discovery/http' /tmp/elven-collector-imports && \
    if grep -Eq '^(github.com/aws/aws-sdk-go/service/s3/s3crypto|golang.org/x/crypto/openpgp)(/|$)' /tmp/elven-collector-imports; then \
        echo 'Collector would link unmaintained S3 encryption or OpenPGP'; exit 1; \
    fi && \
    GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -buildvcs=false \
        -ldflags='-buildid=' -o /out/elven-collector . && \
    go version -m /out/elven-collector > /out/build-info.txt && \
    cp go.mod go.sum /out/ && \
    go list -m -json all > /out/modules.json && \
    go run /src/license-bundle.go /out/licenses < /out/modules.json
FROM ${UPSTREAM_IMAGE} AS certificates
FROM scratch
ARG VERSION=1.0.1-dev
ARG REVISION=unreleased
ARG CREATED
LABEL org.opencontainers.image.title="Elven Collector" \
      org.opencontainers.image.description="Minimal Elven OpenTelemetry Collector built from explicitly pinned upstream components" \
      org.opencontainers.image.vendor="Elven Observability" \
      org.opencontainers.image.source="https://github.com/elven-observability/stack-observability-k8s" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.created="${CREATED}" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.base.name="scratch" \
      org.elvenobservability.collector.core="0.165.0" \
      org.elvenobservability.collector.contrib="0.165.0" \
      org.elvenobservability.collector.privacy="elven_privacy" \
      org.elvenobservability.ca-source.digest="sha256:e40d61f10c9a617cca1ffd1be4d7e2b3a4b0f0001798ff07e58cabe82e618cea"
COPY --from=certificates /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/elven-collector /elven-collector
COPY --from=build /out/go.mod /out/go.sum /out/build-info.txt /usr/share/elven-collector/build/
COPY --from=build /out/licenses /usr/share/licenses/elven-collector/dependencies/
COPY images/licenses/APACHE-2.0.txt images/collector/NOTICE images/collector/builder-config.yaml /usr/share/licenses/elven-collector/
USER 10001:10001
ENTRYPOINT ["/elven-collector"]
