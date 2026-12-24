# Coding Standards for debian-weakkeys

This file specifies the module invariants, coding standards, and required checks for agents and contributors working on this repository.

## Module Overview & Invariants

- **Module path**: `github.com/jsandas/debian-weakkeys`
- **Zero dependencies**: Runtime and tooling (`cmd/pack`) must use the Go standard library only. Do not add external dependencies to `go.mod`.
- **Embedded data format**: `data/blacklist.RSA-{1024,2048,3072,4096}.bin` store Debian `openssl-blacklist` (CVE-2008-0166) hashes as contiguous, tightly packed, strictly ascending 10-byte binary records with no header or delimiters (294,912 records / 2,949,120 bytes per file). RSA-1024 comes from Debian's `openssl-blacklist` 0.5-3 package; RSA-2048/3072/4096 are converted from `CVE-2008-0166/openssl_blocklists`.
- **Ignore upstream scratch files**: `upstream/` (downloaded `.deb` archives and extracted plaintext files) is listed in `.gitignore` and must never be committed, keeping Go module proxy downloads compact.
- **Public API contract**:
  - `FS()` provides a drop-in `io/fs.FS` compatible with `github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/debianweakkey`. It implements `fs.ReadDirFS` and `fs.StatFS`, passes `testing/fstest.TestFS`, and opens files implementing `io.ReaderAt` and `io.Seeker` that format requested ranges on the fly.
  - `BinFS()` exposes the raw embedded `data/blacklist.RSA-*.bin` files rooted at the filenames.
  - `Contains(keySize int, suffix [10]byte) (bool, error)` performs an O(log N) binary search over embedded records with 0 heap allocations per call.
  - `SupportedKeySizes()` returns a fresh copy of `[]int{1024, 2048, 3072, 4096}`.
- **Licensing separation**: Go code is MIT-licensed (`LICENSE`), while embedded blacklist data retains Debian's upstream notice (`UPSTREAM_COPYRIGHT`).

## Required Checks for Agents

Before completing changes, agents must run:

```bash
make test       # Runs go test -race -v ./...
make quality    # Runs fmt-check, vet, go-mod-tidy, and golangci-lint
make security   # Runs gosec ./...
```

When changing `cmd/pack`, `data/*.bin`, or `CHECKSUMS.sha256`, also run:

```bash
make verify     # Round-trip verifies data/*.bin against upstream/ and checks CHECKSUMS.sha256
```

All applicable commands must pass.

## Formatting & Imports

- **gofmt**: Code must be formatted with `gofmt -s` (checked by `make fmt-check`; fix with `make fmt`).
- **goimports**: Enabled in `.golangci.yml` with local prefix `github.com/jsandas/debian-weakkeys`.

## Linters Enabled (`golangci-lint`)

The following linters are enabled in `.golangci.yml` and must pass:

- **errcheck**: Ensures all errors and type assertions (`check-type-assertions: true`) are checked and handled
- **govet**: Runs `go vet` to find suspicious constructs
- **ineffassign**: Detects ineffectual assignments
- **staticcheck**: High-confidence static analysis checks
- **unused**: Finds unused constants, variables, functions, and types
- **revive**: Fast, configurable Go linter (`exported` rule disabled)

## Security Scanning

Security scanning is run separately from `golangci-lint` via `gosec ./...` (`make security`). Intentional exceptions (such as CLI file path handling or world-readable generated repository data assets in `cmd/pack`) should use targeted `// #nosec` justifications where needed.

## Exclusions

- **Presets**: `std-error-handling`, `common-false-positives`
- **Test files (`*_test.go`)**: `errcheck` is disabled

## Best Practices

When writing code for this project:

1. **Zero External Dependencies**: Stick to the Go standard library in both the root package and `cmd/pack`.
2. **Performance & Memory**: Keep `Contains` at `0 allocs/op` and preserve on-the-fly streaming in `virtualFile.ReadAt` without materializing whole blacklist files.
3. **Error Handling**: Check and handle errors and type assertions explicitly; follow the `io.ReaderAt` and `io/fs` contracts strictly (including returning `err == nil` when a read fills `p` ending exactly at EOF).
4. **Static Analysis**: Keep code clean under `govet`, `ineffassign`, `staticcheck`, `unused`, and `revive`.
5. **Formatting & Imports**: Run `gofmt -s` and group local imports under `github.com/jsandas/debian-weakkeys`.
6. **Module & Data Hygiene**: Keep `go.mod` tidy (`go mod tidy -diff`), never commit `upstream/`, and keep `data/*.bin`, `CHECKSUMS.sha256`, and `UPSTREAM_COPYRIGHT` in sync via the `Makefile` targets.
7. **Security**: Address `gosec` findings and document justifications for any intentional exceptions.

## Commands

```bash
make fetch           # Download Debian openssl-blacklist .deb packages and extract files
make generate        # Pack plaintext blacklists into data/*.bin and write CHECKSUMS.sha256
make verify          # Round-trip verify data/*.bin against upstream/ and check CHECKSUMS.sha256
make test            # Run tests with race detector
make test-unit       # Run unit tests with race detector
make quality         # Run fmt-check, vet, go-mod-tidy, and lint
make security        # Run gosec ./...
make lint            # Run golangci-lint (requires installation)
make lint-install    # Install golangci-lint if missing and run linting
make fmt             # Format code with gofmt -s -w .
make fmt-check       # Check code formatting
make vet             # Run go vet ./...
make go-mod-tidy     # Check that go.mod and go.sum are tidy (go mod tidy -diff)
```
