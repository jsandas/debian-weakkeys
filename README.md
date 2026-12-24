# debian-weakkeys

A standalone, zero-dependency Go module that embeds the Debian OpenSSL weak-key
blacklists (CVE-2008-0166, RSA 1024/2048/3072/4096) as tightly packed, strictly
sorted 10-byte binary records while exposing a drop-in `io/fs.FS` compatible
with `github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/debianweakkey`.

## Dataset Provenance

The embedded binary files come from two upstream sources:

- RSA-1024 from Debian's `openssl-blacklist_0.5-3_all.deb` package.
- RSA-2048, RSA-3072 and RSA-4096 converted from the independently generated
  [`CVE-2008-0166/openssl_blocklists`](https://github.com/CVE-2008-0166/openssl_blocklists)
  repository (pinned commit `6fdd1f40e10b0c140406643ea77cdefa289caeef`).
  For each key size, the `le32`, `le64` and `be32` per-architecture
  `blocklist-<size>.db` files are combined: the full 40-character SHA-1 in
  each line is truncated to its last 20 hex characters, then sorted and
  checked for duplicates.

Each resulting line is 20 lowercase hexadecimal characters representing the
lower 80 bits (10 bytes) of `SHA-1("Modulus=" + UPPER_HEX(N) + "\n")`.
For the overlapping sizes (RSA-2048 and RSA-4096), this conversion reproduces
the Debian package's entries exactly.

## Binary Format

Each file in `data/blacklist.RSA-<size>.bin` stores those hashes as
contiguous, tightly packed 10-byte raw records with no header and no
delimiters:

| Property | Value |
| --- | --- |
| Supported RSA key sizes | 1024, 2048, 3072, 4096 |
| Record size | 10 bytes (80 bits) |
| Records per file | 294,912 |
| Exact size per file | 2,949,120 bytes (~2.81 MiB) |
| Total embedded size | 11,796,480 bytes (~11.25 MiB) |
| Ordering | Strictly ascending unsigned lexicographical |

Storing raw 10-byte records instead of 21-byte plaintext lines cuts the Go
module download size by more than half.

## Usage

### Drop-in Integration with `tls-vuln-checker`

`weakkeys.FS()` exposes virtual plaintext files (`blacklist.RSA-1024`,
`blacklist.RSA-2048`, `blacklist.RSA-3072`, `blacklist.RSA-4096`) whose opened
file handles implement `io.ReaderAt` and `io.Seeker`. Only the requested byte
range is formatted to lowercase hex on the fly, so `tls-vuln-checker` can run
an O(log N) binary search with zero heap allocations and no code changes:

```go
import (
	"os"

	weakkeys "github.com/jsandas/debian-weakkeys"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/debianweakkey"
)

check := &debianweakkey.DebianWeakKey{}
if os.Getenv("WEAKKEY_PATH") == "" {
	check.BlacklistFS = weakkeys.FS()
}
```

### Direct Lookup with `Contains`

For direct O(log N), zero-allocation checks against the embedded 10-byte
records:

```go
package main

import (
	"encoding/hex"
	"fmt"

	weakkeys "github.com/jsandas/debian-weakkeys"
)

func main() {
	var suffix [10]byte
	raw, _ := hex.DecodeString("00006aa0ce2cd60e6660")
	copy(suffix[:], raw)

	found, err := weakkeys.Contains(2048, suffix)
	if err != nil {
		panic(err)
	}
	fmt.Printf("RSA-2048 weak key match: %v (supported: %v)\n", found, weakkeys.SupportedKeySizes())
}
```

### Raw Binary Access with `BinFS`

Consumers that want direct access to the raw packed `.bin` files can use
`weakkeys.BinFS()`:

```go
raw, err := fs.ReadFile(weakkeys.BinFS(), "blacklist.RSA-2048.bin")
```

## Reproducing and Verifying the Data

The upstream `.deb` package, `openssl_blocklists` `.db` files, and converted
plaintext files are downloaded to `upstream/` (ignored by `.gitignore` so they
are never packaged by the Go module proxy).

To download the upstream data, convert the `openssl_blocklists` files,
regenerate `data/*.bin` and `CHECKSUMS.sha256`, and verify everything
end-to-end:

```bash
make fetch
make verify
```

To rebuild `data/*.bin` and rewrite `CHECKSUMS.sha256` from `upstream/`:

```bash
make generate
```

`make fetch` uses `dpkg-deb` when available and falls back to `ar` + `tar` on
systems without `dpkg-deb` (such as macOS).

## Inspecting Binary Blacklist Files

To inspect a packed `.bin` file as 20-character lowercase hex lines:

```bash
xxd -p -c 10 data/blacklist.RSA-2048.bin | head
```

## Development Checks

```bash
make test      # go test -race -v ./...
make quality   # gofmt -s check, go vet, go mod tidy -diff, golangci-lint
make security  # gosec ./...
```

## Licensing & Attribution

- The Go code in this repository is licensed under the MIT License — see
  [LICENSE](LICENSE).
- The RSA-1024 blacklist data in `data/blacklist.RSA-1024.bin` is derived from
  Debian's `openssl-blacklist` 0.5-3 package and remains subject to Debian's
  upstream copyright and GPL-3 notice — see [UPSTREAM_COPYRIGHT](UPSTREAM_COPYRIGHT).
- The RSA-2048, RSA-3072 and RSA-4096 blacklist data is derived from
  `CVE-2008-0166/openssl_blocklists`; see that repository for provenance.
