# Build: podman build -t packstation:dev -f Containerfile .
# Run:   podman run --rm packstation:dev version

FROM --platform=$BUILDPLATFORM docker.io/library/golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
WORKDIR /src
ARG VERSION=dev
ARG TARGETOS
ARG TARGETARCH
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath \
      -ldflags "-s -w -X github.com/packstation/packstation/internal/cli.Version=${VERSION}" \
      -o /out/packstation ./cmd/packstation
RUN GOOS=$TARGETOS GOARCH=$TARGETARCH scripts/licenses.sh /out/licenses && cp LICENSE /out/licenses/
RUN mkdir -p /out/data/keys /out/data/quarantine /out/data/release /out/data/worker /out/data/run
# Podman 5 gives an empty volume to the user of each container that mounts it. With this file, the volume of the socket is
# not empty, and stays with the user of Packstation.
RUN touch /out/data/run/.keep

# No shell and no package manager; runs as a non-root user.
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
LABEL org.opencontainers.image.source="https://github.com/packstation/packstation" \
      org.opencontainers.image.description="Packstation, a secure file gateway" \
      org.opencontainers.image.licenses="Apache-2.0"
COPY --from=build /out/packstation /usr/local/bin/packstation
COPY --from=build /out/licenses /licenses
# For volumes: a new volume on one of these directories belongs to the user as well.
COPY --from=build --chown=nonroot:nonroot /out/data /var/lib/packstation
COPY --from=build --chown=nonroot:nonroot /out/data/run /run/packstation
ENTRYPOINT ["packstation"]
CMD ["--help"]
