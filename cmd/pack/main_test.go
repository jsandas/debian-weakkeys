package main

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func Test_parsePlaintext_valid(t *testing.T) {
	input := strings.Join([]string{
		"# Debian OpenSSL weak key blacklist",
		"",
		"00000000000000000001",
		"# inline comment line",
		"0123456789abcdef0123",
		"",
		"ffffffffffffffffffff",
		"",
	}, "\n")

	got, count, err := parsePlaintext(strings.NewReader(input))
	if err != nil {
		t.Fatalf("parsePlaintext returned unexpected error: %v", err)
	}
	if count != 3 {
		t.Fatalf("expected 3 records, got %d", count)
	}
	wantHex := "000000000000000000010123456789abcdef0123ffffffffffffffffffff"
	if gotHex := hex.EncodeToString(got); gotHex != wantHex {
		t.Fatalf("packed hex mismatch:\n got: %s\nwant: %s", gotHex, wantHex)
	}
}

func Test_parsePlaintext_rejectsInvalidInputs(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		wantErr string
	}{
		{
			name:    "unsorted entries",
			input:   "00000000000000000002\n00000000000000000001\n",
			wantErr: "out of ascending order",
		},
		{
			name:    "duplicate entries",
			input:   "0123456789abcdef0123\n0123456789abcdef0123\n",
			wantErr: "duplicate entry",
		},
		{
			name:    "uppercase hex",
			input:   "0123456789ABCDEF0123\n",
			wantErr: "invalid lowercase hex",
		},
		{
			name:    "non-hex character",
			input:   "0123456789abcdef012g\n",
			wantErr: "invalid lowercase hex",
		},
		{
			name:    "too short",
			input:   "0123456789abcdef012\n",
			wantErr: "expected 20 hex characters",
		},
		{
			name:    "too long",
			input:   "0123456789abcdef01234\n",
			wantErr: "expected 20 hex characters",
		},
		{
			name:    "trailing space",
			input:   "0123456789abcdef0123 \n",
			wantErr: "expected 20 hex characters",
		},
		{
			name:    "leading whitespace before comment",
			input:   " # comment\n",
			wantErr: "expected 20 hex characters",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := parsePlaintext(strings.NewReader(tc.input))
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got %q", tc.wantErr, err.Error())
			}
		})
	}
}

func Test_packAndVerifyDir_roundTrip(t *testing.T) {
	inDir := t.TempDir()
	outDir := t.TempDir()

	for _, size := range keySizes {
		lines := []string{
			fmt.Sprintf("# blacklist RSA-%d", size),
			fmt.Sprintf("%020x", size),
			fmt.Sprintf("%020x", size+1),
			fmt.Sprintf("%020x", size+100),
		}
		path := filepath.Join(inDir, fmt.Sprintf("blacklist.RSA-%d", size))
		if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
	}

	if err := packDir(inDir, outDir); err != nil {
		t.Fatalf("packDir failed: %v", err)
	}
	if err := verifyDir(inDir, outDir); err != nil {
		t.Fatalf("verifyDir failed: %v", err)
	}

	// Verify exact byte size for one generated file.
	sampleBin := filepath.Join(outDir, "blacklist.RSA-2048.bin")
	data, err := os.ReadFile(sampleBin)
	if err != nil {
		t.Fatalf("read %s: %v", sampleBin, err)
	}
	if len(data) != 3*recordSize {
		t.Fatalf("expected %d bytes, got %d", 3*recordSize, len(data))
	}
}

func Test_verifyFile_errors(t *testing.T) {
	dir := t.TempDir()
	inPath := filepath.Join(dir, "blacklist.RSA-1024")
	binPath := filepath.Join(dir, "blacklist.RSA-1024.bin")

	plaintext := strings.Join([]string{
		"# header",
		"00000000000000000001",
		"00000000000000000002",
		"",
	}, "\n")
	if err := os.WriteFile(inPath, []byte(plaintext), 0o600); err != nil {
		t.Fatalf("write plaintext: %v", err)
	}
	if _, err := packFile(inPath, binPath); err != nil {
		t.Fatalf("packFile: %v", err)
	}

	origBin, err := os.ReadFile(binPath)
	if err != nil {
		t.Fatalf("read bin: %v", err)
	}

	t.Run("mismatched byte", func(t *testing.T) {
		bad := bytes.Clone(origBin)
		bad[9] ^= 0xff
		badPath := filepath.Join(dir, "bad_byte.bin")
		if err := os.WriteFile(badPath, bad, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := verifyFile(inPath, badPath); err == nil || !strings.Contains(err.Error(), "mismatch") {
			t.Fatalf("expected mismatch error, got %v", err)
		}
	})

	t.Run("length not multiple of 10", func(t *testing.T) {
		badPath := filepath.Join(dir, "bad_len.bin")
		if err := os.WriteFile(badPath, origBin[:15], 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := verifyFile(inPath, badPath); err == nil || !strings.Contains(err.Error(), "not a multiple of 10") {
			t.Fatalf("expected length error, got %v", err)
		}
	})

	t.Run("binary has fewer records", func(t *testing.T) {
		badPath := filepath.Join(dir, "short.bin")
		if err := os.WriteFile(badPath, origBin[:10], 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := verifyFile(inPath, badPath); err == nil || !strings.Contains(err.Error(), "record count mismatch") {
			t.Fatalf("expected count mismatch error, got %v", err)
		}
	})

	t.Run("binary has extra records", func(t *testing.T) {
		extra := append(bytes.Clone(origBin), make([]byte, recordSize)...)
		badPath := filepath.Join(dir, "long.bin")
		if err := os.WriteFile(badPath, extra, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := verifyFile(inPath, badPath); err == nil || !strings.Contains(err.Error(), "record count mismatch") {
			t.Fatalf("expected count mismatch error, got %v", err)
		}
	})
}

func Test_parseOpenSSLBlocklistLine(t *testing.T) {
	validHash := strings.Repeat("0", 20) + "0000000000000000000a"
	got, err := parseOpenSSLBlocklistLine("2048 123 rnd i386 "+validHash, 2048)
	if err != nil {
		t.Fatalf("parseOpenSSLBlocklistLine returned unexpected error: %v", err)
	}
	if got != "0000000000000000000a" {
		t.Fatalf("expected suffix %q, got %q", "0000000000000000000a", got)
	}

	tests := []struct {
		name    string
		line    string
		size    int
		wantErr string
	}{
		{
			name:    "wrong field count",
			line:    "2048 123 rnd i386",
			size:    2048,
			wantErr: "expected 5 fields",
		},
		{
			name:    "wrong key size",
			line:    "4096 123 rnd i386 " + validHash,
			size:    2048,
			wantErr: "does not match expected 2048",
		},
		{
			name:    "short hash",
			line:    "2048 123 rnd i386 " + validHash[1:],
			size:    2048,
			wantErr: "expected 40 hex characters",
		},
		{
			name:    "uppercase hash",
			line:    "2048 123 rnd i386 " + strings.Repeat("A", 40),
			size:    2048,
			wantErr: "invalid lowercase hex",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseOpenSSLBlocklistLine(tc.line, tc.size)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
			}
		})
	}
}

func Test_convertDir(t *testing.T) {
	inDir := t.TempDir()
	outDir := t.TempDir()

	writeDB := func(arch, name string, lines []string) {
		t.Helper()
		dir := filepath.Join(inDir, arch)
		if err := os.MkdirAll(dir, 0o750); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
	}

	prefix := strings.Repeat("a", 20)
	writeDB("le32", "blocklist-2048.db", []string{
		"2048 0 rnd i386 " + prefix + "00000000000000000003",
		"2048 1 nornd i386 " + prefix + "00000000000000000002",
	})
	writeDB("be32", "blocklist-2048.db", []string{
		"2048 0 rnd ppc64 " + prefix + "00000000000000000001",
		"2048 1 nornd ppc64 " + prefix + "00000000000000000004",
	})
	writeDB("le64", "blocklist-3072.db", []string{
		"3072 0 rnd x86_64 " + strings.Repeat("f", 20) + "ffffffffffffffffffff",
	})

	if err := convertDir(inDir, outDir); err != nil {
		t.Fatalf("convertDir failed: %v", err)
	}

	want2048 := "00000000000000000001000000000000000000020000000000000000000300000000000000000004"
	f, err := os.Open(filepath.Join(outDir, "blacklist.RSA-2048"))
	if err != nil {
		t.Fatalf("open converted RSA-2048: %v", err)
	}
	defer func() { _ = f.Close() }()
	packed, count, err := parsePlaintext(f)
	if err != nil {
		t.Fatalf("parse converted RSA-2048: %v", err)
	}
	if count != 4 {
		t.Fatalf("expected 4 RSA-2048 records, got %d", count)
	}
	if got := hex.EncodeToString(packed); got != want2048 {
		t.Fatalf("converted RSA-2048 mismatch:\n got: %s\nwant: %s", got, want2048)
	}

	data3072, err := os.ReadFile(filepath.Join(outDir, "blacklist.RSA-3072"))
	if err != nil {
		t.Fatalf("read converted RSA-3072: %v", err)
	}
	if !strings.Contains(string(data3072), "\nffffffffffffffffffff\n") {
		t.Fatalf("converted RSA-3072 missing expected suffix:\n%s", data3072)
	}
}

func Test_convertDir_rejectsDuplicateEntries(t *testing.T) {
	inDir := t.TempDir()
	outDir := t.TempDir()
	dir := filepath.Join(inDir, "le32")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	hash := strings.Repeat("a", 40)
	lines := []string{
		"2048 0 rnd i386 " + hash,
		"2048 1 rnd i386 " + hash,
	}
	path := filepath.Join(dir, "blocklist-2048.db")
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := convertDir(inDir, outDir); err == nil || !strings.Contains(err.Error(), "duplicate entry") {
		t.Fatalf("expected duplicate entry error, got %v", err)
	}
}
