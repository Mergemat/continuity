GO ?= go
DIST ?= dist
# Pass paths and versions as literal data, including spaces and dollar signs.
override DIST := $(value DIST)
export DIST VERSION
COMMANDS := continuity continuity-check
HOST_COMMANDS := $(COMMANDS) $(if $(filter Darwin,$(shell uname -s)),continuity-core)
GO_LDFLAGS ?= -s -w
FLAGS := -trimpath -buildvcs=false -ldflags="$(GO_LDFLAGS)"

.PHONY: test build linux macos release

test:
	$(GO) vet ./...
	$(GO) test -race -shuffle=on ./...

build:
	mkdir -p "$$DIST"
	set -e; for bin in $(HOST_COMMANDS); do \
		CGO_ENABLED=0 $(GO) build $(FLAGS) -o "$$DIST/$$bin" ./cmd/$$bin; \
	done

linux:
	mkdir -p "$$DIST"
	set -e; for arch in amd64 arm64; do \
		for bin in $(COMMANDS); do \
			CGO_ENABLED=0 GOOS=linux GOARCH=$$arch $(GO) build $(FLAGS) -o "$$DIST/$$bin-linux-$$arch" ./cmd/$$bin; \
		done; \
	done

# A local preview for both Mac architectures. Each build starts from
# a private directory so existing dist files never enter the archive.
macos:
	@test "$$(uname -s)" = Darwin || { echo 'macos requires macOS signing tools' >&2; exit 1; }
	@set -eu; \
	mkdir -p "$$DIST"; \
	work=$$(mktemp -d "$$DIST/.macos-XXXXXXXX"); \
	trap 'rm -rf "$$work"' EXIT; \
	mkdir "$$work/macos-universal"; \
	for bin in continuity-core $(COMMANDS); do \
		flags="$(GO_LDFLAGS)"; \
		if [ "$$bin" = continuity ]; then \
			row=$$(shasum -a 256 "$$work/macos-universal/continuity-core"); \
			pin=$${row%% *}; test "$${#pin}" -eq 64; \
			flags="$$flags -X github.com/Mergemat/continuity/internal/buildinfo.MacCoreSHA256=$$pin"; \
		fi; \
		for arch in arm64 amd64; do \
			CGO_ENABLED=0 GOOS=darwin GOARCH=$$arch $(GO) build -trimpath -buildvcs=false -ldflags="$$flags" -o "$$work/$$arch" ./cmd/$$bin; \
		done; \
		out="$$work/macos-universal/$$bin"; \
		lipo -create "$$work/arm64" "$$work/amd64" -output "$$out"; \
		case "$$(lipo -archs "$$out")" in "arm64 x86_64"|"x86_64 arm64") ;; *) exit 1 ;; esac; \
		codesign --force --sign - --timestamp=none "$$out"; \
		codesign --verify --strict --all-architectures "$$out"; \
	done; \
	(cd "$$work/macos-universal"; \
		shasum -a 256 $(COMMANDS) continuity-core > SHA256SUMS; \
		COPYFILE_DISABLE=1 tar -czf ../continuity-macos-universal.tar.gz $(COMMANDS) continuity-core SHA256SUMS); \
	mkdir -p "$$DIST/macos-universal"; \
	for file in $(COMMANDS) continuity-core SHA256SUMS; do \
		mv -f "$$work/macos-universal/$$file" "$$DIST/macos-universal/$$file"; \
	done; \
	mv -f "$$work/continuity-macos-universal.tar.gz" "$$DIST/continuity-macos-universal.tar.gz"

release: override VERSION := $(value VERSION)
release:
	@tools/release/package.sh
