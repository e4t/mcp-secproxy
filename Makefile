# Copyright SUSE LLC
# SPDX-License-Identifier: MIT

# Keep all Go caches inside the repository (both are git-ignored):
#   .gomodcache - module download cache, only needed by "tidy" and "vendor"
#   .gocache    - build and test cache
# External modules are vendored into ./vendor (git-ignored); while it
# exists, go build/test use it automatically (-mod=vendor).

GO ?= go

export GOMODCACHE  := $(CURDIR)/.gomodcache
export GOCACHE     := $(CURDIR)/.gocache
export GOFLAGS     := -modcacherw
export GOTOOLCHAIN := local

.PHONY: all build test race vet fmt tidy vendor clean distclean

all: build

build:
	$(GO) build -o bin/mcp-secproxy ./cmd/mcp-secproxy

test:
	$(GO) test ./...

race:
	$(GO) test -race -count=1 ./...

vet:
	$(GO) vet ./...

fmt:
	gofmt -l -w $$(find . -name '*.go' -not -path './vendor/*' -not -path './.gomodcache/*')

tidy:
	$(GO) mod tidy

vendor: tidy
	$(GO) mod vendor

clean:
	rm -rf bin

distclean: clean
	rm -rf vendor .gocache .gomodcache
