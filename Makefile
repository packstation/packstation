# packstation - build and test.

VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -X github.com/packstation/packstation/internal/cli.Version=$(VERSION)
DIST    := dist
GO      ?= go
IMAGE   ?= packstation:$(VERSION)
ENGINE  ?= podman
GOLANGCILINT_VERSION ?= v2.16.0

# To use scanner-clamav from a directory in "image" and all tests, set SCANNER_CLAMAV_DIR.
ifneq ($(SCANNER_CLAMAV_DIR),)
export SCANNER_CLAMAV_IMAGE := localhost/scanner-clamav:local
endif

# The race detector needs cgo, so it is skipped where there is no C compiler.
RACE := $(if $(filter 1,$(shell $(GO) env CGO_ENABLED)),-race,)

.PHONY: all help build image dev token check test test-s3 test-db test-db-login test-dex test-ldap test-scanner-clamav test-pages test-compose test-compose-alone test-trial test-kube test-vm test-restore test-old-worker test-release e2e cover vet fmt fmt-check tidy-check lint api-docs docs docs-serve site-node

all: build

## help: list the commands
help:
	@sed -n 's/^## //p' Makefile | awk '{name = $$1; sub(/:$$/, "", name); sub(/^[^ ]* /, ""); printf "%-10s %s\n", name, $$0}'

## build: compile the binary into dist/
build:
	@mkdir -p $(DIST)
	$(GO) build -ldflags "$(LDFLAGS)" -o $(DIST)/packstation ./cmd/packstation
	@echo "built $(DIST)/packstation ($(VERSION))"

## image: build the container image (SCANNER_CLAMAV_DIR=../scanner-clamav also builds the one of scanner-clamav, and the tests use it)
image:
	$(if $(SCANNER_CLAMAV_DIR),$(ENGINE) build --build-arg VERSION=local -t $(SCANNER_CLAMAV_IMAGE) -f $(SCANNER_CLAMAV_DIR)/Containerfile $(SCANNER_CLAMAV_DIR))
	$(ENGINE) build --build-arg VERSION=$(VERSION) -t $(IMAGE) -f Containerfile .

## dev: run Packstation with a new database and test users (needs podman; PORT=8080, LDAP=activeDirectory or other for an LDAP directory)
dev: build
	@PORT="$(PORT)" LDAP="$(LDAP)" scripts/dev.sh

## token: print an access token for make dev (WHO=ada, rob or uma)
token:
	@WHO="$(WHO)" scripts/token.sh

## check: the code checks and most tests, several at a time (needs podman)
check:
	@$(MAKE) --no-print-directory -j4 -Otarget fmt-check tidy-check vet lint test test-db test-db-login test-s3 test-dex test-ldap test-scanner-clamav
	@echo "all checks passed"

## test: unit tests with the race detector (COVER=1 also measures the coverage, which compiles most packages many times)
test:
	$(GO) test -timeout=20m $(RACE) $(if $(COVER),-covermode=atomic -coverprofile=coverage.out -coverpkg=./...) ./...

## test-s3: storage tests against an S3 server in a container (needs podman)
test-s3:
	@GO="$(GO)" scripts/test-s3.sh $(RACE)

## test-db: tests that need PostgreSQL, against a server in a container (needs podman; PKG=./internal/access for one package, PART=1/2 for the first half)
test-db:
	@GO="$(GO)" PKG="$(PKG)" PART="$(PART)" scripts/test-db.sh $(RACE)

## test-db-login: log in to PostgreSQL with a client certificate and over a Unix socket (needs podman and OpenSSL)
test-db-login:
	@GO="$(GO)" scripts/test-db-login.sh

## test-dex: sign-in with a real identity provider in a container (needs podman)
test-dex:
	@GO="$(GO)" scripts/test-dex.sh $(RACE)

## test-ldap: read users and groups, and sign in, with Samba (as Active Directory) and OpenLDAP in containers (needs podman)
test-ldap:
	@GO="$(GO)" scripts/test-ldap.sh $(RACE)

## test-scanner-clamav: check that the image of scanner-clamav is public, and was tested with the ClamAV image in deploy (needs the internet)
test-scanner-clamav:
	@scripts/scanner-clamav.sh

## test-pages: check every page of the web interface in Chrome with axe-core (needs podman, Node.js and Chrome)
test-pages: build
	@scripts/test-pages.sh

## e2e: test the container image with a worker and everything else that it needs (needs podman and 3 GB of memory)
e2e: image
	@GO="$(GO)" IMAGE="$(IMAGE)" scripts/e2e.sh

## test-compose: start the files in deploy/compose with the image and check them (needs podman and 2 GB of memory)
test-compose: image
	@GO="$(GO)" IMAGE="$(IMAGE)" scripts/test-compose.sh

## test-compose-alone: the same with a worker that is deployed on its own, as on another host (needs podman and 2 GB of memory)
test-compose-alone: image
	@GO="$(GO)" IMAGE="$(IMAGE)" scripts/test-compose.sh alone

## test-trial: start the trial of docs/getting-started.md twice and check it (needs podman and 2 GB of memory)
test-trial: image
	@IMAGE="$(IMAGE)" ENGINE="$(ENGINE)" scripts/test-trial.sh

## test-kube: start the files in deploy/kube with podman kube play and check them (needs podman and 2 GB of memory)
test-kube: image
	@GO="$(GO)" IMAGE="$(IMAGE)" scripts/test-kube.sh

## test-vm: follow the guide in a virtual machine with Fedora and SELinux, and restart it (needs KVM, QEMU, podman, jq and 6 GB of memory; MODE=compose or kube)
MODE ?= compose kube
test-vm: image
	@for mode in $(MODE); do GO="$(GO)" IMAGE="$(IMAGE)" scripts/test-vm.sh $$mode || exit 1; done

## test-restore: restore a backup with the container image, as the guide tells (needs podman, jq and 1 GB of memory)
test-restore: image
	@IMAGE="$(IMAGE)" scripts/test-restore.sh

## test-old-worker: update Central, but not the workers of the last release, and scan files (needs podman, jq, the internet and 1 GB of memory)
test-old-worker: image
	@GO="$(GO)" IMAGE="$(IMAGE)" scripts/test-old-worker.sh

## test-release: test the scripts of a release without publishing anything (needs Node.js)
test-release:
	@GO="$(GO)" scripts/test-release.sh

## cover: coverage per package, then the HTML report in the browser
cover: COVER = 1
cover: test
	@scripts/coverage-summary.sh coverage.out
	$(GO) tool cover -html=coverage.out

vet:
	$(GO) vet ./...

## fmt: format the code
fmt:
	gofmt -l -w .

fmt-check:
	@files=$$(gofmt -l .); [ -z "$$files" ] || { echo "run make fmt:" $$files >&2; exit 1; }

tidy-check:
	$(GO) mod tidy -diff

## lint: run golangci-lint (config: .golangci.yml)
lint:
	$(GO) run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCILINT_VERSION) run --timeout 10m

## api-docs: browse the API in Swagger UI, with a mock server to try requests (needs podman)
api-docs:
	@scripts/api-docs.sh

# npm of an older Node.js stops with an error that does not name the version.
site-node:
	@node -e 'const [major, minor] = process.versions.node.split(".").map(Number); if (major < 22 || major === 22 && minor < 12) { console.error("The site needs Node.js 22.12 or newer, this is " + process.version); process.exit(1); }'

## docs: build the documentation site into website/build (needs Node.js 22.12 or newer)
docs: site-node
	cd website && npm ci --ignore-scripts --no-fund --no-audit && npm run build

## docs-serve: show the documentation site and reload it after every change
docs-serve: site-node
	cd website && npm ci --ignore-scripts --no-fund --no-audit && npm start
