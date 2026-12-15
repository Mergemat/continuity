GO ?= go
DIST ?= dist
COMMANDS := continuity continuity-check
HOST_COMMANDS := $(COMMANDS) $(if $(filter Darwin,$(shell uname -s)),continuity-core)
FLAGS := -trimpath -buildvcs=false -ldflags="-s -w"

.PHONY: test build linux

test:
	$(GO) vet ./...
	$(GO) test -race -shuffle=on ./...

build:
	mkdir -p $(DIST)
	set -e; for bin in $(HOST_COMMANDS); do \
		CGO_ENABLED=0 $(GO) build $(FLAGS) -o $(DIST)/$$bin ./cmd/$$bin; \
	done

linux:
	mkdir -p $(DIST)
	set -e; for arch in amd64 arm64; do \
		for bin in $(COMMANDS); do \
			CGO_ENABLED=0 GOOS=linux GOARCH=$$arch $(GO) build $(FLAGS) -o $(DIST)/$$bin-linux-$$arch ./cmd/$$bin; \
		done; \
	done
