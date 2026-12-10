# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
# CI supplies deterministic CGO-disabled binaries built with the pinned Go toolchain.
FROM scratch
ARG TARGETARCH
COPY --chmod=0555 bin/${TARGETARCH}/elven-admission /elven-admission
USER 65532:65532
EXPOSE 9443
ENTRYPOINT ["/elven-admission"]
