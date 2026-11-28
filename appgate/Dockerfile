# ─── EndoriumFort — Application access gate image (#132) ─────────────────
# Direct web access to published applications, one subdomain each. Separate
# from the bastion image on purpose: its own container, non-root, read-only
# root filesystem friendly — /data (the journal) is the only writable path.
#
# Build: docker build -t endoriumfort-appgate appgate/

# Cross-compiled on the build host: multi-arch images need no emulation.
FROM --platform=$BUILDPLATFORM golang:1.27-trixie AS build
ARG TARGETOS=linux
ARG TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY *.go ./
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w" -o /out/endoriumfort-appgate . \
  && mkdir -p /out/data

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/endoriumfort-appgate /endoriumfort-appgate
COPY --from=build --chown=65532:65532 /out/data /data
USER 65532:65532
ENV EF_APP_LISTEN=:8091 \
    EF_APP_DATA_DIR=/data
VOLUME ["/data"]
EXPOSE 8091
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD ["/endoriumfort-appgate", "healthcheck"]
ENTRYPOINT ["/endoriumfort-appgate"]
