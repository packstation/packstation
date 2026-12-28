# Build: podman build -t packstation:dev -f Containerfile .
# Run:   podman run --rm packstation:dev version

FROM --platform=$BUILDPLATFORM docker.io/library/golang:1.27-alpine AS build
WORKDIR /src
ARG VERSION=dev
ARG TARGETOS
ARG TARGETARCH
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath \
      -ldflags "-s -w -X github.com/podcd/packstation/internal/cli.Version=${VERSION}" \
      -o /out/packstation ./cmd/packstation
RUN mkdir -p /out/data/keys /out/data/quarantine /out/data/release /out/data/worker /out/data/run

# No shell and no package manager; runs as a non-root user.
FROM gcr.io/distroless/static-debian12:nonroot
LABEL org.opencontainers.image.source="https://github.com/podcd/packstation" \
      org.opencontainers.image.description="Packstation, a secure file gateway" \
      org.opencontainers.image.licenses="Apache-2.0"
COPY --from=build /out/packstation /usr/local/bin/packstation
# For volumes: a new volume on one of these directories belongs to the user as well.
COPY --from=build --chown=nonroot:nonroot /out/data /var/lib/packstation
COPY --from=build --chown=nonroot:nonroot /out/data/run /run/packstation
ENTRYPOINT ["packstation"]
CMD ["--help"]
