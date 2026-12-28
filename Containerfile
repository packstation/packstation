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

# No shell and no package manager; runs as a non-root user.
FROM gcr.io/distroless/static-debian12:nonroot
LABEL org.opencontainers.image.source="https://github.com/podcd/packstation" \
      org.opencontainers.image.description="Packstation, a secure file gateway"
COPY --from=build /out/packstation /usr/local/bin/packstation
ENTRYPOINT ["packstation"]
CMD ["--help"]
