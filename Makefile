.PHONY: fetch generate verify test test-unit fmt fmt-check vet go-mod-tidy lint lint-install quality security help

UPSTREAM_DIR := upstream
DATA_DIR := data
CHECKSUMS_FILE := CHECKSUMS.sha256

DEB_BASE := openssl-blacklist_0.5-3_all.deb
DEB_EXTRA := openssl-blacklist-extra_0.5-3_all.deb
DEB_BASE_URL := http://launchpadlibrarian.net/74015798/$(DEB_BASE)
DEB_EXTRA_URL := http://launchpadlibrarian.net/74015799/$(DEB_EXTRA)

BLACKLIST_FILES := \
	blacklist.RSA-512 \
	blacklist.RSA-1024 \
	blacklist.RSA-2048 \
	blacklist.RSA-4096

CHECKSUM_TARGETS := \
	$(UPSTREAM_DIR)/$(DEB_BASE) \
	$(UPSTREAM_DIR)/$(DEB_EXTRA) \
	$(UPSTREAM_DIR)/blacklist.RSA-512 \
	$(UPSTREAM_DIR)/blacklist.RSA-1024 \
	$(UPSTREAM_DIR)/blacklist.RSA-2048 \
	$(UPSTREAM_DIR)/blacklist.RSA-4096 \
	$(DATA_DIR)/blacklist.RSA-512.bin \
	$(DATA_DIR)/blacklist.RSA-1024.bin \
	$(DATA_DIR)/blacklist.RSA-2048.bin \
	$(DATA_DIR)/blacklist.RSA-4096.bin

SHA256 := $(shell command -v sha256sum >/dev/null 2>&1 && echo "sha256sum" || echo "shasum -a 256")

fetch:
	mkdir -p $(UPSTREAM_DIR)
	curl -fsSL $(DEB_BASE_URL) -o $(UPSTREAM_DIR)/$(DEB_BASE)
	curl -fsSL $(DEB_EXTRA_URL) -o $(UPSTREAM_DIR)/$(DEB_EXTRA)
	rm -rf $(UPSTREAM_DIR)/extract
	mkdir -p $(UPSTREAM_DIR)/extract
	@if command -v dpkg-deb >/dev/null 2>&1; then \
		dpkg-deb -x $(UPSTREAM_DIR)/$(DEB_BASE) $(UPSTREAM_DIR)/extract; \
		dpkg-deb -x $(UPSTREAM_DIR)/$(DEB_EXTRA) $(UPSTREAM_DIR)/extract; \
	else \
		mkdir -p $(UPSTREAM_DIR)/extract/deb1 $(UPSTREAM_DIR)/extract/deb2; \
		(cd $(UPSTREAM_DIR)/extract/deb1 && ar x ../../$(DEB_BASE) && tar -xf data.tar.* -C ..); \
		(cd $(UPSTREAM_DIR)/extract/deb2 && ar x ../../$(DEB_EXTRA) && tar -xf data.tar.* -C ..); \
	fi
	@for f in $(BLACKLIST_FILES); do \
		cp $(UPSTREAM_DIR)/extract/usr/share/openssl-blacklist/$$f $(UPSTREAM_DIR)/$$f; \
	done
	cp $(UPSTREAM_DIR)/extract/usr/share/doc/openssl-blacklist/copyright UPSTREAM_COPYRIGHT
	rm -rf $(UPSTREAM_DIR)/extract

generate:
	go run ./cmd/pack -in $(UPSTREAM_DIR) -out $(DATA_DIR)
	$(SHA256) $(CHECKSUM_TARGETS) > $(CHECKSUMS_FILE)

verify:
	go run ./cmd/pack -verify -in $(UPSTREAM_DIR) -out $(DATA_DIR)
	$(SHA256) -c $(CHECKSUMS_FILE)

test:
	go test -race -v ./...

test-unit:
	go test -race -v ./...

fmt:
	gofmt -s -w .

fmt-check:
	@unformatted="$$(gofmt -s -l .)"; \
	if [ -n "$$unformatted" ]; then \
		echo "Code is not formatted. Please run 'make fmt':"; \
		echo "$$unformatted"; \
		exit 1; \
	fi
	@echo "Code formatting is correct"

vet:
	go vet ./...

go-mod-tidy:
	go mod tidy -diff
	@echo "go.mod and go.sum are tidy"

lint:
	golangci-lint run --timeout=5m

lint-install:
	@if ! command -v golangci-lint >/dev/null 2>&1; then \
		echo "Installing golangci-lint..."; \
		go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@latest; \
	fi
	golangci-lint run --timeout=5m

quality: fmt-check vet go-mod-tidy lint
	@echo "All code quality checks passed!"

security:
	gosec ./...

help:
	@echo "Available targets:"
	@echo "  fetch        - Download Debian openssl-blacklist .deb packages and extract files"
	@echo "  generate     - Pack plaintext blacklists into data/*.bin and write CHECKSUMS.sha256"
	@echo "  verify       - Round-trip verify data/*.bin against upstream/ and check CHECKSUMS.sha256"
	@echo "  test         - Run tests with race detector"
	@echo "  test-unit    - Run unit tests with race detector"
	@echo "  fmt          - Format code with gofmt -s -w ."
	@echo "  fmt-check    - Check code formatting"
	@echo "  vet          - Run go vet ./..."
	@echo "  go-mod-tidy  - Check that go.mod and go.sum are tidy"
	@echo "  lint         - Run golangci-lint"
	@echo "  lint-install - Install golangci-lint if missing and run linting"
	@echo "  quality      - Run fmt-check, vet, go-mod-tidy, and lint"
	@echo "  security     - Run gosec ./..."
	@echo "  help         - Show this help message"
