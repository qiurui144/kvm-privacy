# kvm-privacy Makefile
#
# All targets assume execution inside qiurui144/kvm-build-env Docker image.
# Direct invocation on host is gated by KVM_BUILD_ENV=1 (escape hatch for
# CI / local hacking) per parent KVM derivative-repo standard.

SHELL := /bin/bash

# Build-env gate: set KVM_BUILD_ENV=1 when running inside the official
# kvm-build-env Docker image (or when you accept host-side toolchain).
ifndef KVM_BUILD_ENV
$(error KVM_BUILD_ENV is not set. Run inside qiurui144/kvm-build-env Docker image, or set KVM_BUILD_ENV=1 to opt into host build. See DEVELOP.md.)
endif

CARGO        ?= cargo
CARGO_FLAGS  ?=
BUILD_DIR    ?= build

.PHONY: all build test lint fmt clean release help

all: build

help:
	@echo "make build    — cargo build --release (workspace)"
	@echo "make test     — cargo test --workspace"
	@echo "make lint     — cargo clippy --workspace -- -D warnings"
	@echo "make fmt      — cargo fmt --all"
	@echo "make release  — strip-ready release binaries → build/"
	@echo "make clean    — rm -rf build/ (cargo cache untouched)"

build:
	$(CARGO) build --workspace --release $(CARGO_FLAGS)
	mkdir -p $(BUILD_DIR)
	cp target/release/kvm-privacy-api $(BUILD_DIR)/ || true

test:
	$(CARGO) test --workspace $(CARGO_FLAGS)

lint:
	$(CARGO) clippy --workspace --all-targets -- -D warnings

fmt:
	$(CARGO) fmt --all

release: build
	@echo "release artifacts in $(BUILD_DIR)/"
	@ls -lh $(BUILD_DIR)/

clean:
	rm -rf $(BUILD_DIR)
