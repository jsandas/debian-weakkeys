.PHONY: fetch generate verify test test-unit fmt fmt-check vet go-mod-tidy lint lint-install quality security help

UPSTREAM_DIR := upstream
DATA_DIR := data
CHECKSUMS_FILE := CHECKSUMS.sha256

DEB_BASE := openssl-blacklist_0.5-3_all.deb
DEB_BASE_URL := http://launchpadlibrarian.net/74015798/$(DEB_BASE)
DEB_BLACKLIST_FILES := blacklist.RSA-1024

OPENSSL_BLOCKLISTS_COMMIT := 6fdd1f40e10b0c140406643ea77cdefa289caeef
OPENSSL_BLOCKLISTS_ARCHES := le32 le64 be32
OPENSSL_BLOCKLIST_SIZES := 2048 3072 4096
OPENSSL_BLOCKLISTS_DIR := $(UPSTREAM_DIR)/openssl_blocklists
OPENSSL_BLOCKLISTS_URL := https://raw.githubusercontent.com/CVE-2008-0166/openssl_blocklists/$(OPENSSL_BLOCKLISTS_COMMIT)

BLACKLIST_SIZES := 1024 $(OPENSSL_BLOCKLIST_SIZES)
BLACKLIST_FILES := $(addprefix blacklist.RSA-,$(BLACKLIST_SIZES))

CHECKSUM_TARGETS := \
	$(UPSTREAM_DIR)/$(DEB_BASE) \
	$(foreach size,$(BLACKLIST_SIZES),$(UPSTREAM_DIR)/blacklist.RSA-$(size)) \
	$(foreach size,$(OPENSSL_BLOCKLIST_SIZES),$(foreach arch,$(OPENSSL_BLOCKLISTS_ARCHES),$(OPENSSL_BLOCKLISTS_DIR)/$(arch)/blocklist-$(size).db)) \
	$(foreach size,$(BLACKLIST_SIZES),$(DATA_DIR)/blacklist.RSA-$(size).bin)

SHA256 := $(shell command -v sha256sum >/dev/null 2>&1 && echo "sha256sum" || echo "shasum -a 256")

fetch:
	mkdir -p $(UPSTREAM_DIR)
	curl -fsSL $(DEB_BASE_URL) -o $(UPSTREAM_DIR)/$(DEB_BASE)
	rm -f $(UPSTREAM_DIR)/blacklist.RSA-*
	rm -rf $(UPSTREAM_DIR)/extract
	mkdir -p $(UPSTREAM_DIR)/extract
	@if command -v dpkg-deb >/dev/null 2>&1; then \
		dpkg-deb -x $(UPSTREAM_DIR)/$(DEB_BASE) $(UPSTREAM_DIR)/extract; \
	else \
		mkdir -p $(UPSTREAM_DIR)/extract/deb1; \
		(cd $(UPSTREAM_DIR)/extract/deb1 && ar x ../../$(DEB_BASE) && tar -xf data.tar.* -C ..); \
	fi
	@for f in $(DEB_BLACKLIST_FILES); do \
		cp $(UPSTREAM_DIR)/extract/usr/share/openssl-blacklist/$$f $(UPSTREAM_DIR)/$$f; \
	done
	cp $(UPSTREAM_DIR)/extract/usr/share/doc/openssl-blacklist/copyright UPSTREAM_COPYRIGHT
	rm -rf $(UPSTREAM_DIR)/extract
	rm -rf $(OPENSSL_BLOCKLISTS_DIR)
	@for size in $(OPENSSL_BLOCKLIST_SIZES); do \
		for arch in $(OPENSSL_BLOCKLISTS_ARCHES); do \
			mkdir -p $(OPENSSL_BLOCKLISTS_DIR)/$$arch; \
			curl -fsSL $(OPENSSL_BLOCKLISTS_URL)/$$arch/blocklist-$$size.db -o $(OPENSSL_BLOCKLISTS_DIR)/$$arch/blocklist-$$size.db; \
		done; \
	done
	go run ./cmd/pack -convert -in $(OPENSSL_BLOCKLISTS_DIR) -out $(UPSTREAM_DIR)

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
	@echo "  fetch        - Download Debian openssl-blacklist .deb and openssl_blocklists .db files, then convert"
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
