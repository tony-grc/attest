# attest: build and verification targets
#
# Targets are declared here from the first commit so the build surface is
# visible before it is implemented. Bodies marked TODO name the milestone that
# fills them in; they are not silently-passing stubs.
#
# SOURCE_DATE_EPOCH discipline: reproducible builds and deterministic artifacts
# are a non-negotiable requirement of SPEC.md, but there is no artifact to make
# reproducible yet. When the first binary ships (milestone 6), SOURCE_DATE_EPOCH
# is set from the commit timestamp and honored by every target that embeds a
# time or emits an archive. Until then, no target here embeds a timestamp, which
# is the only reason its absence is currently harmless.

GO ?= go

.PHONY: all build test fuzz lint lint-go lint-text sbom reproducible clean help

all: build

## build: compile all packages
# CGO_ENABLED=0 from the first package: SPEC.md requires a single static
# binary, so nothing is ever allowed to build only with cgo.
build:
	CGO_ENABLED=0 $(GO) build ./...

## test: run the test suite
# -count=1 defeats the test cache so a run here always executes the tests,
# including the redaction, scope-enforcement and round-trip tests that
# SPEC.md's quality bar names. Fuzz targets run as regular tests with their
# seed corpus; see `fuzz` below for a timed run.
test:
	$(GO) test -count=1 ./...

## fuzz: run every fuzz target for FUZZTIME (default 30s) each
# The fact and scope parsers must not panic on any input (SPEC.md). A
# finding is written under the package's testdata/fuzz directory; commit it
# as a regression seed once fixed.
FUZZTIME ?= 30s
fuzz:
	$(GO) test ./internal/fact -run '^$$' -fuzz '^FuzzParse$$' -fuzztime $(FUZZTIME)
	$(GO) test ./internal/scope -run '^$$' -fuzz '^FuzzParse$$' -fuzztime $(FUZZTIME)

## lint: run golangci-lint, then the repository text rules
# The linter version is pinned in .github/workflows/ci.yml, which runs
# golangci-lint through its official action (same version, same
# .golangci.yml) and then `make lint-text`, so local and CI results agree.
# Locally, install the pinned release binary from the golangci-lint release
# page (verify its checksum) into your PATH.
lint: lint-go lint-text

lint-go:
	golangci-lint run ./...

## lint-text: repository text rules: no em dash in any tracked file
EMDASH := $(shell printf '\342\200\224')
lint-text:
	@if git grep -I -l "$(EMDASH)" -- . >/dev/null; then \
		echo "lint: em dash found in:"; git grep -I -l "$(EMDASH)" -- .; exit 1; fi
	@echo "lint: text rules ok"

## sbom: generate a Software Bill of Materials
# TODO(milestone 6): generate at build time and publish with each release.
# VERIFYING.md commits to this; see the "SBOM" section there.
sbom:
	@echo "sbom: milestone 6, no dependencies and no artifact to describe yet"
	@exit 1

## reproducible: build twice and verify byte-identical output
# TODO(milestone 6): build the release artifacts twice under SOURCE_DATE_EPOCH
# and diff the checksums. This is the strongest claim VERIFYING.md makes.
reproducible:
	@echo "milestone 6"

## clean: remove build output
clean:
	rm -rf dist bin
	$(GO) clean

## help: list available targets
help:
	@grep -E '^## ' $(MAKEFILE_LIST) | sed 's/## /  /'
