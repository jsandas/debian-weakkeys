// Command pack converts Debian OpenSSL weak-key plaintext blacklists into
// tightly packed, strictly sorted 10-byte binary records and verifies exact
// round-trip equivalence between plaintext and binary files.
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
	"strings"
)

const (
	recordSize    = 10
	hexRecordSize = recordSize * 2
)

var keySizes = []int{512, 1024, 2048, 4096}

func main() {
	inDir := flag.String("in", "upstream", "input directory containing blacklist.RSA-<size> plaintext files")
	outDir := flag.String("out", "data", "output directory for blacklist.RSA-<size>.bin files")
	verify := flag.Bool("verify", false, "verify round-trip equivalence between plaintext and .bin files")
	flag.Parse()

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
