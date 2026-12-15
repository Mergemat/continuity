GO ?= go
DIST ?= dist
CMD := ./cmd/continuity-check
FLAGS := -trimpath -buildvcs=false -ldflags="-s -w"

.PHONY: test build linux

test:
	$(GO) vet ./...
	$(GO) test -race -shuffle=on ./...

build:
	mkdir -p $(DIST)
	CGO_ENABLED=0 $(GO) build $(FLAGS) -o $(DIST)/continuity-check $(CMD)

linux:
	mkdir -p $(DIST)
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $(GO) build $(FLAGS) -o $(DIST)/continuity-check-linux-amd64 $(CMD)
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 $(GO) build $(FLAGS) -o $(DIST)/continuity-check-linux-arm64 $(CMD)
