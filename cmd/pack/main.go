// Command pack converts Debian OpenSSL weak-key plaintext blacklists into
// tightly packed, strictly sorted 10-byte binary records and verifies exact
// round-trip equivalence between plaintext and binary files. It can also
// convert CVE-2008-0166/openssl_blocklists .db files into Debian-compatible
// plaintext blacklists.
package main

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

const (
	recordSize      = 10
	hexRecordSize   = recordSize * 2
	fullSHA1HexSize = 40
)

var keySizes = []int{1024, 2048, 3072, 4096}

func main() {
	inDir := flag.String("in", "upstream", "input directory containing blacklist.RSA-<size> plaintext files")
	outDir := flag.String("out", "data", "output directory for blacklist.RSA-<size>.bin or converted plaintext files")
	verify := flag.Bool("verify", false, "verify round-trip equivalence between plaintext and .bin files")
	convert := flag.Bool("convert", false, "convert CVE-2008-0166/openssl_blocklists .db files into plaintext files")
	flag.Parse()

	if *convert {
		if err := convertDir(*inDir, *outDir); err != nil {
			fmt.Fprintf(os.Stderr, "convert failed: %v\n", err)
			os.Exit(1)
		}
		return
	}

	if *verify {
		if err := verifyDir(*inDir, *outDir); err != nil {
			fmt.Fprintf(os.Stderr, "verify failed: %v\n", err)
			os.Exit(1)
		}
		return
	}

	if err := packDir(*inDir, *outDir); err != nil {
		fmt.Fprintf(os.Stderr, "pack failed: %v\n", err)
		os.Exit(1)
	}
}

func isLowerHex(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f')
}

func parseHexRecord(line string) ([recordSize]byte, error) {
	var rec [recordSize]byte
	if len(line) != hexRecordSize {
		return rec, fmt.Errorf("expected %d hex characters, got %d (%q)", hexRecordSize, len(line), line)
	}
	for i := 0; i < hexRecordSize; i++ {
		if !isLowerHex(line[i]) {
			return rec, fmt.Errorf("invalid lowercase hex character %q at index %d (%q)", line[i], i, line)
		}
	}
	if _, err := hex.Decode(rec[:], []byte(line)); err != nil {
		return rec, fmt.Errorf("decode hex %q: %w", line, err)
	}
	return rec, nil
}

func parsePlaintext(r io.Reader) ([]byte, int, error) {
	scanner := bufio.NewScanner(r)
	var packed []byte
	var prev [recordSize]byte
	hasPrev := false
	lineNum := 0
	count := 0

	for scanner.Scan() {
		lineNum++
		line := scanner.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		rec, err := parseHexRecord(line)
		if err != nil {
			return nil, 0, fmt.Errorf("line %d: %w", lineNum, err)
		}
		if hasPrev {
			cmp := bytes.Compare(prev[:], rec[:])
			if cmp == 0 {
				return nil, 0, fmt.Errorf("line %d: duplicate entry %q", lineNum, line)
			}
			if cmp > 0 {
				return nil, 0, fmt.Errorf("line %d: entry %q is out of ascending order", lineNum, line)
			}
		}

		packed = append(packed, rec[:]...)
		prev = rec
		hasPrev = true
		count++
	}
	if err := scanner.Err(); err != nil {
		return nil, 0, fmt.Errorf("scan plaintext: %w", err)
	}
	return packed, count, nil
}

func packFile(inPath, outPath string) (int, error) {
	cleanIn := filepath.Clean(inPath)
	// #nosec G304 -- CLI intentionally opens user-specified input directory paths.
	f, err := os.Open(cleanIn)
	if err != nil {
		return 0, fmt.Errorf("open %s: %w", cleanIn, err)
	}
	defer func() { _ = f.Close() }()

	packed, count, err := parsePlaintext(f)
	if err != nil {
		return 0, fmt.Errorf("parse %s: %w", cleanIn, err)
	}

	cleanOut := filepath.Clean(outPath)
	// #nosec G306 -- generated blacklist data files are intended to be world-readable repository assets.
	if err := os.WriteFile(cleanOut, packed, 0o644); err != nil {
		return 0, fmt.Errorf("write %s: %w", cleanOut, err)
	}
	return count, nil
}

func packDir(inDir, outDir string) error {
	if err := os.MkdirAll(filepath.Clean(outDir), 0o750); err != nil {
		return fmt.Errorf("create output directory %s: %w", outDir, err)
	}

	for _, size := range keySizes {
		inName := fmt.Sprintf("blacklist.RSA-%d", size)
		outName := fmt.Sprintf("blacklist.RSA-%d.bin", size)
		inPath := filepath.Join(inDir, inName)
		outPath := filepath.Join(outDir, outName)

		count, err := packFile(inPath, outPath)
		if err != nil {
			return err
		}
		fmt.Printf("packed %s -> %s (%d records, %d bytes)\n", inPath, outPath, count, count*recordSize)
	}
	return nil
}

func verifyFile(inPath, binPath string) (int, error) {
	cleanBin := filepath.Clean(binPath)
	// #nosec G304 -- CLI intentionally reads user-specified binary directory paths.
	binData, err := os.ReadFile(cleanBin)
	if err != nil {
		return 0, fmt.Errorf("read %s: %w", cleanBin, err)
	}
	if len(binData)%recordSize != 0 {
		return 0, fmt.Errorf("%s: byte length %d is not a multiple of %d", cleanBin, len(binData), recordSize)
	}
	binCount := len(binData) / recordSize

	cleanIn := filepath.Clean(inPath)
	// #nosec G304 -- CLI intentionally opens user-specified input directory paths.
	f, err := os.Open(cleanIn)
	if err != nil {
		return 0, fmt.Errorf("open %s: %w", cleanIn, err)
	}
	defer func() { _ = f.Close() }()

	scanner := bufio.NewScanner(f)
	var prev [recordSize]byte
	hasPrev := false
	lineNum := 0
	idx := 0

	for scanner.Scan() {
		lineNum++
		line := scanner.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		rec, err := parseHexRecord(line)
		if err != nil {
			return 0, fmt.Errorf("%s line %d: %w", cleanIn, lineNum, err)
		}
		if hasPrev {
			cmp := bytes.Compare(prev[:], rec[:])
			if cmp == 0 {
				return 0, fmt.Errorf("%s line %d: duplicate entry %q", cleanIn, lineNum, line)
			}
			if cmp > 0 {
				return 0, fmt.Errorf("%s line %d: entry %q is out of ascending order", cleanIn, lineNum, line)
			}
		}

		if idx >= binCount {
			return 0, fmt.Errorf("record count mismatch between %s and %s: plaintext has more than %d records", cleanIn, cleanBin, binCount)
		}
		got := hex.EncodeToString(binData[idx*recordSize : (idx+1)*recordSize])
		if got != line {
			return 0, fmt.Errorf("record %d mismatch: plaintext=%q binary=%q", idx, line, got)
		}

		prev = rec
		hasPrev = true
		idx++
	}
	if err := scanner.Err(); err != nil {
		return 0, fmt.Errorf("scan %s: %w", cleanIn, err)
	}
	if idx != binCount {
		return 0, fmt.Errorf("record count mismatch between %s (%d) and %s (%d)", cleanIn, idx, cleanBin, binCount)
	}
	return idx, nil
}

func verifyDir(inDir, outDir string) error {
	var errs []error
	for _, size := range keySizes {
		inName := fmt.Sprintf("blacklist.RSA-%d", size)
		binName := fmt.Sprintf("blacklist.RSA-%d.bin", size)
		inPath := filepath.Join(inDir, inName)
		binPath := filepath.Join(outDir, binName)

		count, err := verifyFile(inPath, binPath)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		fmt.Printf("verified %s <-> %s (%d records, %d bytes)\n", inPath, binPath, count, count*recordSize)
	}
	return errors.Join(errs...)
}

func parseOpenSSLBlocklistLine(line string, expectedSize int) (string, error) {
	fields := strings.Fields(line)
	if len(fields) != 5 {
		return "", fmt.Errorf("expected 5 fields, got %d (%q)", len(fields), line)
	}
	if fields[0] != strconv.Itoa(expectedSize) {
		return "", fmt.Errorf("key size %q does not match expected %d", fields[0], expectedSize)
	}
	fullHash := fields[4]
	if len(fullHash) != fullSHA1HexSize {
		return "", fmt.Errorf("expected %d hex characters for full SHA-1, got %d (%q)", fullSHA1HexSize, len(fullHash), fullHash)
	}
	for i := 0; i < len(fullHash); i++ {
		if !isLowerHex(fullHash[i]) {
			return "", fmt.Errorf("invalid lowercase hex character %q at index %d", fullHash[i], i)
		}
	}
	return fullHash[len(fullHash)-hexRecordSize:], nil
}

func convertOpenSSLBlocklistFile(inPath string, expectedSize int) ([]string, error) {
	cleanIn := filepath.Clean(inPath)
	// #nosec G304 -- CLI intentionally reads user-specified input directory paths.
	f, err := os.Open(cleanIn)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", cleanIn, err)
	}
	defer func() { _ = f.Close() }()

	var suffixes []string
	scanner := bufio.NewScanner(f)
	lineNum := 0
	for scanner.Scan() {
		lineNum++
		suffix, err := parseOpenSSLBlocklistLine(scanner.Text(), expectedSize)
		if err != nil {
			return nil, fmt.Errorf("%s line %d: %w", cleanIn, lineNum, err)
		}
		suffixes = append(suffixes, suffix)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan %s: %w", cleanIn, err)
	}
	return suffixes, nil
}

func convertDir(inDir, outDir string) error {
	cleanIn := filepath.Clean(inDir)
	archEntries, err := os.ReadDir(cleanIn)
	if err != nil {
		return fmt.Errorf("read input directory %s: %w", cleanIn, err)
	}

	bySize := make(map[int][]string)
	for _, archEntry := range archEntries {
		if !archEntry.IsDir() {
			continue
		}
		archDir := filepath.Join(cleanIn, archEntry.Name())
		fileEntries, err := os.ReadDir(archDir)
		if err != nil {
			return fmt.Errorf("read architecture directory %s: %w", archDir, err)
		}
		for _, fileEntry := range fileEntries {
			if fileEntry.IsDir() {
				continue
			}
			name := fileEntry.Name()
			if !strings.HasPrefix(name, "blocklist-") || !strings.HasSuffix(name, ".db") {
				continue
			}
			sizeStr := strings.TrimSuffix(strings.TrimPrefix(name, "blocklist-"), ".db")
			size, err := strconv.Atoi(sizeStr)
			if err != nil {
				return fmt.Errorf("%s: invalid key size in filename: %w", filepath.Join(archDir, name), err)
			}
			suffixes, err := convertOpenSSLBlocklistFile(filepath.Join(archDir, name), size)
			if err != nil {
				return err
			}
			bySize[size] = append(bySize[size], suffixes...)
		}
	}
	if len(bySize) == 0 {
		return fmt.Errorf("no openssl_blocklists .db files found in %s", cleanIn)
	}

	cleanOut := filepath.Clean(outDir)
	if err := os.MkdirAll(cleanOut, 0o750); err != nil {
		return fmt.Errorf("create output directory %s: %w", cleanOut, err)
	}

	sizes := make([]int, 0, len(bySize))
	for size := range bySize {
		sizes = append(sizes, size)
	}
	sort.Ints(sizes)

	for _, size := range sizes {
		suffixes := bySize[size]
		sort.Strings(suffixes)
		for i := 1; i < len(suffixes); i++ {
			if suffixes[i] == suffixes[i-1] {
				return fmt.Errorf("RSA-%d: duplicate entry %q", size, suffixes[i])
			}
		}

		var out strings.Builder
		out.Grow(len(suffixes)*(hexRecordSize+1) + 160)
		fmt.Fprintf(&out, "# Derived from CVE-2008-0166/openssl_blocklists blocklist-%d.db files.\n", size)
		out.WriteString("# Each line is the lower 80 bits of SHA-1(Modulus=HEX).\n")
		for _, suffix := range suffixes {
			out.WriteString(suffix)
			out.WriteByte('\n')
		}

		outPath := filepath.Join(cleanOut, fmt.Sprintf("blacklist.RSA-%d", size))
		// #nosec G306 -- generated blacklist data files are intended to be world-readable repository assets.
		if err := os.WriteFile(outPath, []byte(out.String()), 0o644); err != nil {
			return fmt.Errorf("write %s: %w", outPath, err)
		}
		fmt.Printf("converted %s (%d records)\n", outPath, len(suffixes))
	}
	return nil
}
