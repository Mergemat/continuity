BIN := dist/flow
COMMIT := $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
LDFLAGS := -X github.com/Mergemat/continuity/internal/buildinfo.Commit=$(COMMIT)

.PHONY: build test release
build:
	go build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN)/continuity ./cmd/continuity
	go build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN)/continuity-core ./cmd/continuity-core

test: build
	test "$$(go list -m all)" = "github.com/Mergemat/continuity"
	go vet ./...
	go test -race -count=1 -timeout=2m ./...
	python3 tools/smoke.py $(BIN)

release:
	test -n "$(VERSION)"
	bash tools/release/package.sh "$(VERSION)" "$(BIN)"
