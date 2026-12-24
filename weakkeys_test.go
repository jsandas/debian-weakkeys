package weakkeys

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"sync"
	"testing"
	"testing/fstest"
)

const (
	expectedRecordCount = 294912
	expectedRawSize     = expectedRecordCount * recordSize
	expectedVirtualSize = expectedRecordCount * virtualLineLen
)

func mustDecodeSuffix(t *testing.T, hexStr string) [10]byte {
	t.Helper()
	var suffix [10]byte
	raw, err := hex.DecodeString(hexStr)
	if err != nil {
		t.Fatalf("decode hex %q: %v", hexStr, err)
	}
	if len(raw) != 10 {
		t.Fatalf("expected 10 bytes for %q, got %d", hexStr, len(raw))
	}
	copy(suffix[:], raw)
	return suffix
}

func TestFS_TestFS(t *testing.T) {
	if err := fstest.TestFS(
		FS(),
		"blacklist.RSA-1024",
		"blacklist.RSA-2048",
		"blacklist.RSA-3072",
		"blacklist.RSA-4096",
	); err != nil {
		t.Fatalf("fstest.TestFS(FS()) failed: %v", err)
	}

	if err := fstest.TestFS(
		BinFS(),
		"blacklist.RSA-1024.bin",
		"blacklist.RSA-2048.bin",
		"blacklist.RSA-3072.bin",
		"blacklist.RSA-4096.bin",
	); err != nil {
		t.Fatalf("fstest.TestFS(BinFS()) failed: %v", err)
	}
}

func TestVirtualFile_ReaderAtAndSeeker(t *testing.T) {
	fsys := FS()
	f, err := fsys.Open("blacklist.RSA-2048")
	if err != nil {
		t.Fatalf("open blacklist.RSA-2048: %v", err)
	}
	defer f.Close()

	ra, ok := f.(io.ReaderAt)
	if !ok {
		t.Fatalf("opened file does not implement io.ReaderAt")
	}
	seeker, ok := f.(io.Seeker)
	if !ok {
		t.Fatalf("opened file does not implement io.Seeker")
	}

	info, err := f.Stat()
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if info.Size() != expectedVirtualSize {
		t.Fatalf("expected virtual size %d, got %d", expectedVirtualSize, info.Size())
	}
	if info.Mode() != 0o444 {
		t.Fatalf("expected mode 0444, got %o", info.Mode())
	}
	if info.IsDir() {
		t.Fatalf("expected IsDir() == false")
	}

	// Read full ground truth for the first 4 lines directly from BinFS.
	rawBin, err := fs.ReadFile(BinFS(), "blacklist.RSA-2048.bin")
	if err != nil {
		t.Fatalf("read bin: %v", err)
	}
	var headBuf bytes.Buffer
	for i := 0; i < 4; i++ {
		headBuf.WriteString(hex.EncodeToString(rawBin[i*recordSize : (i+1)*recordSize]))
		headBuf.WriteByte('\n')
	}
	headWant := headBuf.Bytes()

	t.Run("unaligned offsets", func(t *testing.T) {
		for _, tc := range []struct {
			off int64
			len int
		}{
			{0, 21},
			{1, 10},
			{7, 5},
			{19, 1},
			{20, 1},
			{22, 19},
		} {
			buf := make([]byte, tc.len)
			n, err := ra.ReadAt(buf, tc.off)
			if err != nil {
				t.Fatalf("ReadAt(off=%d, len=%d) unexpected err: %v", tc.off, tc.len, err)
			}
			if n != tc.len {
				t.Fatalf("ReadAt(off=%d, len=%d) got n=%d", tc.off, tc.len, n)
			}
			want := headWant[tc.off : tc.off+int64(tc.len)]
			if !bytes.Equal(buf, want) {
				t.Fatalf("ReadAt(off=%d, len=%d) got %q, want %q", tc.off, tc.len, buf, want)
			}
		}
	})

	t.Run("one byte reads across line boundary", func(t *testing.T) {
		var got []byte
		one := make([]byte, 1)
		for off := int64(0); off < 42; off++ {
			n, err := ra.ReadAt(one, off)
			if err != nil || n != 1 {
				t.Fatalf("ReadAt(off=%d) got n=%d, err=%v", off, n, err)
			}
			got = append(got, one[0])
		}
		if !bytes.Equal(got, headWant[:42]) {
			t.Fatalf("1-byte reads mismatch:\n got: %q\nwant: %q", got, headWant[:42])
		}
	})

	t.Run("read spanning multiple line boundaries", func(t *testing.T) {
		buf := make([]byte, 40)
		n, err := ra.ReadAt(buf, 15)
		if err != nil || n != 40 {
			t.Fatalf("ReadAt(15, 40) got n=%d, err=%v", n, err)
		}
		if !bytes.Equal(buf, headWant[15:55]) {
			t.Fatalf("spanning read mismatch:\n got: %q\nwant: %q", buf, headWant[15:55])
		}
	})

	lastLine := []byte(hex.EncodeToString(rawBin[len(rawBin)-recordSize:]) + "\n")

	t.Run("read ending exactly at EOF returns nil error", func(t *testing.T) {
		buf := make([]byte, virtualLineLen)
		n, err := ra.ReadAt(buf, expectedVirtualSize-virtualLineLen)
		if err != nil {
			t.Fatalf("expected nil error when ending exactly at EOF, got %v", err)
		}
		if n != virtualLineLen {
			t.Fatalf("expected n=%d, got %d", virtualLineLen, n)
		}
		if !bytes.Equal(buf, lastLine) {
			t.Fatalf("last line mismatch: got %q, want %q", buf, lastLine)
		}
	})

	t.Run("read crossing EOF returns partial bytes and io.EOF", func(t *testing.T) {
		buf := make([]byte, 30)
		n, err := ra.ReadAt(buf, expectedVirtualSize-10)
		if !errors.Is(err, io.EOF) {
			t.Fatalf("expected io.EOF, got %v", err)
		}
		if n != 10 {
			t.Fatalf("expected n=10, got %d", n)
		}
		if !bytes.Equal(buf[:n], lastLine[virtualLineLen-10:]) {
			t.Fatalf("tail mismatch: got %q, want %q", buf[:n], lastLine[virtualLineLen-10:])
		}
	})

	t.Run("read at and past EOF", func(t *testing.T) {
		buf := make([]byte, 16)
		for _, off := range []int64{expectedVirtualSize, expectedVirtualSize + 100} {
			n, err := ra.ReadAt(buf, off)
			if n != 0 || !errors.Is(err, io.EOF) {
				t.Fatalf("ReadAt(off=%d) expected (0, io.EOF), got (%d, %v)", off, n, err)
			}
		}
	})

	t.Run("negative offset", func(t *testing.T) {
		buf := make([]byte, 10)
		n, err := ra.ReadAt(buf, -1)
		if n != 0 || !errors.Is(err, fs.ErrInvalid) {
			t.Fatalf("ReadAt(off=-1) expected (0, ErrInvalid), got (%d, %v)", n, err)
		}
	})

	t.Run("zero length read", func(t *testing.T) {
		n, err := ra.ReadAt(nil, 0)
		if n != 0 || err != nil {
			t.Fatalf("ReadAt(nil, 0) expected (0, nil), got (%d, %v)", n, err)
		}
	})

	t.Run("seek contract", func(t *testing.T) {
		pos, err := seeker.Seek(21, io.SeekStart)
		if err != nil || pos != 21 {
			t.Fatalf("SeekStart(21) got (%d, %v)", pos, err)
		}
		buf := make([]byte, 21)
		n, err := f.Read(buf)
		if err != nil || n != 21 || !bytes.Equal(buf, headWant[21:42]) {
			t.Fatalf("Read after SeekStart failed: n=%d err=%v got=%q", n, err, buf)
		}

		pos, err = seeker.Seek(-21, io.SeekCurrent)
		if err != nil || pos != 21 {
			t.Fatalf("SeekCurrent(-21) got (%d, %v)", pos, err)
		}

		pos, err = seeker.Seek(-21, io.SeekEnd)
		if err != nil || pos != expectedVirtualSize-21 {
			t.Fatalf("SeekEnd(-21) got (%d, %v)", pos, err)
		}
		n, err = f.Read(buf)
		if err != nil || n != 21 || !bytes.Equal(buf, lastLine) {
			t.Fatalf("Read after SeekEnd failed: n=%d err=%v got=%q", n, err, buf)
		}

		// Seeking past EOF is allowed; subsequent Read returns io.EOF.
		pos, err = seeker.Seek(10, io.SeekEnd)
		if err != nil || pos != expectedVirtualSize+10 {
			t.Fatalf("SeekEnd(10) got (%d, %v)", pos, err)
		}
		n, err = f.Read(buf)
		if n != 0 || !errors.Is(err, io.EOF) {
			t.Fatalf("Read past EOF got (%d, %v)", n, err)
		}

		if _, err := seeker.Seek(-1, io.SeekStart); !errors.Is(err, fs.ErrInvalid) {
			t.Fatalf("negative Seek expected ErrInvalid, got %v", err)
		}
		if _, err := seeker.Seek(0, 99); !errors.Is(err, fs.ErrInvalid) {
			t.Fatalf("invalid whence expected ErrInvalid, got %v", err)
		}
	})

	t.Run("concurrent ReadAt", func(t *testing.T) {
		var wg sync.WaitGroup
		for i := 0; i < 8; i++ {
			idx := i % 4
			wg.Add(1)
			go func() {
				defer wg.Done()
				buf := make([]byte, virtualLineLen)
				off := int64(idx) * virtualLineLen
				want := headWant[off : off+virtualLineLen]
				for j := 0; j < 200; j++ {
					n, err := ra.ReadAt(buf, off)
					if err != nil || n != virtualLineLen || !bytes.Equal(buf, want) {
						t.Errorf("concurrent ReadAt failed: n=%d err=%v got=%q want=%q", n, err, buf, want)
						return
					}
				}
			}()
		}
		wg.Wait()
	})
}

func TestContainsAndFS_Correctness(t *testing.T) {
	sizes := SupportedKeySizes()
	if len(sizes) != 4 || sizes[0] != 1024 || sizes[1] != 2048 || sizes[2] != 3072 || sizes[3] != 4096 {
		t.Fatalf("unexpected SupportedKeySizes: %v", sizes)
	}
	// Mutating the returned slice must not affect subsequent calls.
	sizes[0] = 999
	if SupportedKeySizes()[0] != 1024 {
		t.Fatalf("SupportedKeySizes did not return a fresh copy")
	}

	fsys := FS()
	binFS := BinFS()

	for _, keySize := range SupportedKeySizes() {
		t.Run(fmt.Sprintf("RSA-%d", keySize), func(t *testing.T) {
			rawBin, err := fs.ReadFile(binFS, fmt.Sprintf("blacklist.RSA-%d.bin", keySize))
			if err != nil {
				t.Fatalf("read bin: %v", err)
			}
			if len(rawBin) != expectedRawSize {
				t.Fatalf("expected raw size %d, got %d", expectedRawSize, len(rawBin))
			}

			f, err := fsys.Open(fmt.Sprintf("blacklist.RSA-%d", keySize))
			if err != nil {
				t.Fatalf("open virtual file: %v", err)
			}
			defer f.Close()
			ra := f.(io.ReaderAt)

			indices := []int{0, expectedRecordCount / 2, expectedRecordCount - 1}
			for _, idx := range indices {
				var suffix [10]byte
				copy(suffix[:], rawBin[idx*recordSize:(idx+1)*recordSize])

				found, err := Contains(keySize, suffix)
				if err != nil {
					t.Fatalf("Contains(%d, idx=%d) error: %v", keySize, idx, err)
				}
				if !found {
					t.Fatalf("Contains(%d, idx=%d) returned false for present entry", keySize, idx)
				}

				line := make([]byte, virtualLineLen)
				n, err := ra.ReadAt(line, int64(idx)*virtualLineLen)
				if err != nil || n != virtualLineLen {
					t.Fatalf("ReadAt(idx=%d) got n=%d, err=%v", idx, n, err)
				}
				wantLine := hex.EncodeToString(suffix[:]) + "\n"
				if string(line) != wantLine {
					t.Fatalf("ReadAt(idx=%d) got %q, want %q", idx, line, wantLine)
				}
			}

			// Verify missing sentinel hashes miss.
			for _, miss := range [][10]byte{
				{},
				{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
			} {
				found, err := Contains(keySize, miss)
				if err != nil {
					t.Fatalf("Contains miss error: %v", err)
				}
				if found {
					t.Fatalf("Contains(%d, %x) unexpectedly returned true", keySize, miss)
				}
			}
		})
	}

	t.Run("known weak Debian RSA-1024, RSA-2048, and RSA-3072 entries", func(t *testing.T) {
		known := []struct {
			keySize int
			hexHash string
		}{
			{1024, "00005890bc78bcbee3ca"},
			{2048, "00006aa0ce2cd60e6660"},
			{3072, "00000d76363e394f6410"},
		}
		for _, tc := range known {
			suffix := mustDecodeSuffix(t, tc.hexHash)
			found, err := Contains(tc.keySize, suffix)
			if err != nil {
				t.Fatalf("Contains(%d, %s) error: %v", tc.keySize, tc.hexHash, err)
			}
			if !found {
				t.Fatalf("expected known weak key RSA-%d %s to match", tc.keySize, tc.hexHash)
			}
		}

		// Cross-size check: RSA-1024 entry should miss in RSA-2048.
		rsa1024Only := mustDecodeSuffix(t, "00005890bc78bcbee3ca")
		found, err := Contains(2048, rsa1024Only)
		if err != nil {
			t.Fatalf("Contains cross-size error: %v", err)
		}
		if found {
			t.Fatalf("expected RSA-1024 entry to miss in RSA-2048")
		}
	})

	t.Run("ReaderAt binary search matches Contains", func(t *testing.T) {
		f, err := fsys.Open("blacklist.RSA-2048")
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		ra := f.(io.ReaderAt)
		info, err := f.Stat()
		if err != nil {
			t.Fatal(err)
		}

		search := func(target string) bool {
			lo := int64(0)
			hi := info.Size() / virtualLineLen
			var line [virtualLineLen]byte
			for lo < hi {
				mid := lo + (hi-lo)/2
				if _, err := ra.ReadAt(line[:], mid*virtualLineLen); err != nil {
					t.Fatalf("ReadAt(mid=%d): %v", mid, err)
				}
				got := string(line[:20])
				if got == target {
					return true
				}
				if got < target {
					lo = mid + 1
				} else {
					hi = mid
				}
			}
			return false
		}

		if !search("00006aa0ce2cd60e6660") {
			t.Fatalf("ReaderAt binary search missed known RSA-2048 entry")
		}
		if search("00000000000000000000") {
			t.Fatalf("ReaderAt binary search matched absent entry")
		}
	})

	t.Run("unsupported key sizes", func(t *testing.T) {
		var suffix [10]byte
		for _, size := range []int{0, -1, 512, 768, 8192} {
			found, err := Contains(size, suffix)
			if found {
				t.Fatalf("Contains(%d) returned true", size)
			}
			if !errors.Is(err, ErrUnsupportedKeySize) {
				t.Fatalf("Contains(%d) expected ErrUnsupportedKeySize, got %v", size, err)
			}
		}
	})
}

func TestContains_ZeroAllocs(t *testing.T) {
	hit := mustDecodeSuffix(t, "00006aa0ce2cd60e6660")
	miss := [10]byte{0xde, 0xad, 0xbe, 0xef, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55}

	// Warm up lazy embedded load before measuring allocations.
	if found, err := Contains(2048, hit); err != nil || !found {
		t.Fatalf("warm-up Contains hit failed: found=%v err=%v", found, err)
	}

	hitAllocs := testing.AllocsPerRun(1000, func() {
		_, _ = Contains(2048, hit)
	})
	if hitAllocs != 0 {
		t.Fatalf("expected 0 allocs/op for Contains hit, got %v", hitAllocs)
	}

	missAllocs := testing.AllocsPerRun(1000, func() {
		_, _ = Contains(2048, miss)
	})
	if missAllocs != 0 {
		t.Fatalf("expected 0 allocs/op for Contains miss, got %v", missAllocs)
	}
}

func BenchmarkContains(b *testing.B) {
	var hit [10]byte
	raw, err := hex.DecodeString("00006aa0ce2cd60e6660")
	if err != nil {
		b.Fatal(err)
	}
	copy(hit[:], raw)

	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := Contains(2048, hit); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkVirtualFileReadAt(b *testing.B) {
	f, err := FS().Open("blacklist.RSA-2048")
	if err != nil {
		b.Fatal(err)
	}
	defer f.Close()
	ra := f.(io.ReaderAt)
	var buf [virtualLineLen]byte

	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := ra.ReadAt(buf[:], int64(i%expectedRecordCount)*virtualLineLen); err != nil {
			b.Fatal(err)
		}
	}
}
