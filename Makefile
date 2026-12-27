# packstation - build and test.

VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -X github.com/podcd/packstation/internal/cli.Version=$(VERSION)
DIST    := dist
GO      ?= go
IMAGE   ?= packstation:$(VERSION)
# Keep in sync with .github/workflows/ci.yml.
GOLANGCILINT_VERSION ?= v2.13.2

# The race detector needs cgo, so it is skipped where there is no C compiler.
RACE := $(if $(filter 1,$(shell $(GO) env CGO_ENABLED)),-race,)

.PHONY: all build image test test-s3 test-db test-dex cover vet fmt lint api-docs

all: build

## build: compile the binary into dist/
build:
	@mkdir -p $(DIST)
	$(GO) build -ldflags "$(LDFLAGS)" -o $(DIST)/packstation ./cmd/packstation
	@echo "built $(DIST)/packstation ($(VERSION))"

## image: build the container image
image:
	podman build --build-arg VERSION=$(VERSION) -t $(IMAGE) -f Containerfile .

## test: unit tests with the race detector and coverage
test:
	$(GO) test $(RACE) -covermode=atomic -coverprofile=coverage.out -coverpkg=./... ./...

## test-s3: storage tests against an S3 server in a container (needs podman)
test-s3:
	@GO="$(GO)" scripts/test-s3.sh $(RACE)

## test-db: tests that need PostgreSQL, against a server in a container (needs podman)
test-db:
	@GO="$(GO)" scripts/test-db.sh $(RACE)

## test-dex: sign-in with a real identity provider in a container (needs podman)
test-dex:
	@GO="$(GO)" scripts/test-dex.sh $(RACE)

## cover: coverage per package, then the HTML report in the browser
cover: test
	@scripts/coverage-summary.sh coverage.out
	$(GO) tool cover -html=coverage.out

vet:
	$(GO) vet ./...

fmt:
	gofmt -l -w .

## lint: run golangci-lint (config: .golangci.yml)
lint:
	$(GO) run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCILINT_VERSION) run --timeout 10m

## api-docs: browse the API in Swagger UI, with a mock server to try requests (needs podman)
api-docs:
	@scripts/api-docs.sh
