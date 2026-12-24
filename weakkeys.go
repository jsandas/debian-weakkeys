// Package weakkeys embeds the Debian OpenSSL weak-key blacklists
// (CVE-2008-0166, RSA 1024/2048/3072/4096) as tightly packed, strictly sorted
// 10-byte binary records and exposes a drop-in io/fs.FS virtual-text adapter
// alongside direct binary search lookups.
package weakkeys

import (
	"bytes"
	"embed"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"sync"
	"time"
)

const (
	recordSize     = 10
	virtualLineLen = 21 // 20 lowercase hex characters + '\n'
	hexDigits      = "0123456789abcdef"
)

// ErrUnsupportedKeySize is returned when a caller queries an RSA key size that
// is not included in the embedded blacklists.
var ErrUnsupportedKeySize = errors.New("unsupported RSA key size")

//go:embed data/blacklist.RSA-*.bin
var embeddedBinFS embed.FS

var binSubFS = mustSubFS(embeddedBinFS, "data")

func mustSubFS(fsys fs.FS, dir string) fs.FS {
	sub, err := fs.Sub(fsys, dir)
	if err != nil {
		panic(fmt.Sprintf("weakkeys: sub %s: %v", dir, err))
	}
	return sub
}

type blacklistEntry struct {
	keySize     int
	virtualName string
	binPath     string

	dataOnce sync.Once
	raw      []byte

	sizeOnce sync.Once
	vSize    int64
}

func (e *blacklistEntry) data() []byte {
	e.dataOnce.Do(func() {
		raw, err := embeddedBinFS.ReadFile(e.binPath)
		if err != nil {
			panic(fmt.Sprintf("weakkeys: read embedded %s: %v", e.binPath, err))
		}
		if len(raw)%recordSize != 0 {
			panic(fmt.Sprintf("weakkeys: embedded %s size %d is not a multiple of %d", e.binPath, len(raw), recordSize))
		}
		e.raw = raw
	})
	return e.raw
}

func (e *blacklistEntry) virtualSize() int64 {
	e.sizeOnce.Do(func() {
		f, err := embeddedBinFS.Open(e.binPath)
		if err != nil {
			panic(fmt.Sprintf("weakkeys: open embedded %s: %v", e.binPath, err))
		}
		defer func() { _ = f.Close() }()

		info, err := f.Stat()
		if err != nil {
			panic(fmt.Sprintf("weakkeys: stat embedded %s: %v", e.binPath, err))
		}
		if info.Size()%recordSize != 0 {
			panic(fmt.Sprintf("weakkeys: embedded %s size %d is not a multiple of %d", e.binPath, info.Size(), recordSize))
		}
		e.vSize = (info.Size() / recordSize) * virtualLineLen
	})
	return e.vSize
}

func (e *blacklistEntry) fileInfo() virtualFileInfo {
	return virtualFileInfo{
		name: e.virtualName,
		size: e.virtualSize(),
		mode: 0o444,
	}
}

var (
	entry1024 = &blacklistEntry{
		keySize:     1024,
		virtualName: "blacklist.RSA-1024",
		binPath:     "data/blacklist.RSA-1024.bin",
	}
	entry2048 = &blacklistEntry{
		keySize:     2048,
		virtualName: "blacklist.RSA-2048",
		binPath:     "data/blacklist.RSA-2048.bin",
	}
	entry3072 = &blacklistEntry{
		keySize:     3072,
		virtualName: "blacklist.RSA-3072",
		binPath:     "data/blacklist.RSA-3072.bin",
	}
	entry4096 = &blacklistEntry{
		keySize:     4096,
		virtualName: "blacklist.RSA-4096",
		binPath:     "data/blacklist.RSA-4096.bin",
	}
)

// sortedEntries is ordered lexically by virtualName as required by fs.ReadDirFS.
var sortedEntries = []*blacklistEntry{
	entry1024,
	entry2048,
	entry3072,
	entry4096,
}

func entryByKeySize(keySize int) (*blacklistEntry, bool) {
	switch keySize {
	case 1024:
		return entry1024, true
	case 2048:
		return entry2048, true
	case 3072:
		return entry3072, true
	case 4096:
		return entry4096, true
	default:
		return nil, false
	}
}

func entryByName(name string) (*blacklistEntry, bool) {
	switch name {
	case entry1024.virtualName:
		return entry1024, true
	case entry2048.virtualName:
		return entry2048, true
	case entry3072.virtualName:
		return entry3072, true
	case entry4096.virtualName:
		return entry4096, true
	default:
		return nil, false
	}
}

// SupportedKeySizes returns a fresh slice of supported RSA key sizes in
// ascending numerical order.
func SupportedKeySizes() []int {
	return []int{1024, 2048, 3072, 4096}
}

// BinFS returns an fs.FS rooted at the embedded packed binary files
// (blacklist.RSA-<size>.bin).
func BinFS() fs.FS {
	return binSubFS
}

// FS returns an immutable fs.FS exposing virtual plaintext blacklist files
// (blacklist.RSA-1024, blacklist.RSA-2048, blacklist.RSA-3072,
// blacklist.RSA-4096). Opened files implement io.ReaderAt and io.Seeker and
// format only the requested byte range on the fly from the embedded 10-byte
// binary records.
func FS() fs.FS {
	return &virtualFS{}
}

// Contains reports whether the 10-byte weak-key hash suffix is present in the
// blacklist for keySize. It performs an O(log N) binary search directly over
// the embedded packed records with zero heap allocations.
func Contains(keySize int, suffix [10]byte) (bool, error) {
	entry, ok := entryByKeySize(keySize)
	if !ok {
		return false, fmt.Errorf("%w: %d", ErrUnsupportedKeySize, keySize)
	}
	raw := entry.data()
	lo := 0
	hi := len(raw) / recordSize
	for lo < hi {
		mid := lo + (hi-lo)/2
		start := mid * recordSize
		cmp := bytes.Compare(raw[start:start+recordSize], suffix[:])
		if cmp == 0 {
			return true, nil
		}
		if cmp < 0 {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	return false, nil
}

type virtualFS struct{}

var (
	_ fs.FS        = (*virtualFS)(nil)
	_ fs.ReadDirFS = (*virtualFS)(nil)
	_ fs.StatFS    = (*virtualFS)(nil)
)

func (v *virtualFS) Open(name string) (fs.File, error) {
	if !fs.ValidPath(name) {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrInvalid}
	}
	if name == "." {
		return &virtualDir{}, nil
	}
	entry, ok := entryByName(name)
	if !ok {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
	}
	return &virtualFile{
		name: entry.virtualName,
		raw:  entry.data(),
	}, nil
}

func (v *virtualFS) ReadDir(name string) ([]fs.DirEntry, error) {
	if !fs.ValidPath(name) {
		return nil, &fs.PathError{Op: "readdir", Path: name, Err: fs.ErrInvalid}
	}
	if name != "." {
		if _, ok := entryByName(name); ok {
			return nil, &fs.PathError{Op: "readdir", Path: name, Err: fs.ErrInvalid}
		}
		return nil, &fs.PathError{Op: "readdir", Path: name, Err: fs.ErrNotExist}
	}
	entries := make([]fs.DirEntry, len(sortedEntries))
	for i, e := range sortedEntries {
		entries[i] = e.fileInfo()
	}
	return entries, nil
}

func (v *virtualFS) Stat(name string) (fs.FileInfo, error) {
	if !fs.ValidPath(name) {
		return nil, &fs.PathError{Op: "stat", Path: name, Err: fs.ErrInvalid}
	}
	if name == "." {
		return rootDirInfo(), nil
	}
	entry, ok := entryByName(name)
	if !ok {
		return nil, &fs.PathError{Op: "stat", Path: name, Err: fs.ErrNotExist}
	}
	return entry.fileInfo(), nil
}

func rootDirInfo() virtualFileInfo {
	return virtualFileInfo{
		name: ".",
		mode: fs.ModeDir | 0o555,
	}
}

type virtualDir struct {
	offset int
	closed bool
}

var _ fs.ReadDirFile = (*virtualDir)(nil)

func (d *virtualDir) Stat() (fs.FileInfo, error) {
	return rootDirInfo(), nil
}

func (d *virtualDir) Read([]byte) (int, error) {
	return 0, &fs.PathError{Op: "read", Path: ".", Err: fs.ErrInvalid}
}

func (d *virtualDir) ReadDir(n int) ([]fs.DirEntry, error) {
	if d.closed {
		return nil, &fs.PathError{Op: "readdir", Path: ".", Err: fs.ErrClosed}
	}
	remaining := len(sortedEntries) - d.offset
	if n <= 0 {
		if remaining == 0 {
			return nil, nil
		}
		out := make([]fs.DirEntry, remaining)
		for i := 0; i < remaining; i++ {
			out[i] = sortedEntries[d.offset+i].fileInfo()
		}
		d.offset = len(sortedEntries)
		return out, nil
	}
	if remaining == 0 {
		return nil, io.EOF
	}
	count := n
	if count > remaining {
		count = remaining
	}
	out := make([]fs.DirEntry, count)
	for i := 0; i < count; i++ {
		out[i] = sortedEntries[d.offset+i].fileInfo()
	}
	d.offset += count
	return out, nil
}

func (d *virtualDir) Close() error {
	d.closed = true
	return nil
}

type virtualFile struct {
	name   string
	raw    []byte
	offset int64
	closed bool
}

var (
	_ fs.File     = (*virtualFile)(nil)
	_ io.ReaderAt = (*virtualFile)(nil)
	_ io.Seeker   = (*virtualFile)(nil)
)

func (f *virtualFile) size() int64 {
	return int64(len(f.raw)/recordSize) * virtualLineLen
}

func (f *virtualFile) Stat() (fs.FileInfo, error) {
	return virtualFileInfo{
		name: f.name,
		size: f.size(),
		mode: 0o444,
	}, nil
}

func (f *virtualFile) Read(p []byte) (int, error) {
	n, err := f.ReadAt(p, f.offset)
	f.offset += int64(n)
	return n, err
}

func (f *virtualFile) ReadAt(p []byte, off int64) (int, error) {
	if f.closed {
		return 0, &fs.PathError{Op: "read", Path: f.name, Err: fs.ErrClosed}
	}
	if off < 0 {
		return 0, &fs.PathError{Op: "read", Path: f.name, Err: fs.ErrInvalid}
	}
	size := f.size()
	if off >= size {
		return 0, io.EOF
	}
	if len(p) == 0 {
		return 0, nil
	}

	toRead := len(p)
	var err error
	if int64(toRead) > size-off {
		toRead = int(size - off)
		err = io.EOF
	}

	// Format only the requested [off, off+toRead) slice from packed 10-byte records.
	cur := off
	for i := 0; i < toRead; i++ {
		recIdx := cur / virtualLineLen
		col := int(cur % virtualLineLen)
		if col == virtualLineLen-1 {
			p[i] = '\n'
		} else {
			b := f.raw[recIdx*recordSize+int64(col/2)]
			if col%2 == 0 {
				p[i] = hexDigits[b>>4]
			} else {
				p[i] = hexDigits[b&0x0f]
			}
		}
		cur++
	}
	return toRead, err
}

func (f *virtualFile) Seek(offset int64, whence int) (int64, error) {
	if f.closed {
		return 0, &fs.PathError{Op: "seek", Path: f.name, Err: fs.ErrClosed}
	}
	var abs int64
	switch whence {
	case io.SeekStart:
		abs = offset
	case io.SeekCurrent:
		abs = f.offset + offset
	case io.SeekEnd:
		abs = f.size() + offset
	default:
		return 0, &fs.PathError{Op: "seek", Path: f.name, Err: fs.ErrInvalid}
	}
	if abs < 0 {
		return 0, &fs.PathError{Op: "seek", Path: f.name, Err: fs.ErrInvalid}
	}
	f.offset = abs
	return abs, nil
}

func (f *virtualFile) Close() error {
	f.closed = true
	return nil
}

type virtualFileInfo struct {
	name string
	size int64
	mode fs.FileMode
}

var (
	_ fs.FileInfo = virtualFileInfo{}
	_ fs.DirEntry = virtualFileInfo{}
)

func (i virtualFileInfo) Name() string               { return i.name }
func (i virtualFileInfo) Size() int64                { return i.size }
func (i virtualFileInfo) Mode() fs.FileMode          { return i.mode }
func (i virtualFileInfo) ModTime() time.Time         { return time.Time{} }
func (i virtualFileInfo) IsDir() bool                { return i.mode.IsDir() }
func (i virtualFileInfo) Sys() any                   { return nil }
func (i virtualFileInfo) Type() fs.FileMode          { return i.mode.Type() }
func (i virtualFileInfo) Info() (fs.FileInfo, error) { return i, nil }
