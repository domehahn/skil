package artifact

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
)

// TreeDigest is the tree digest of the UNPACKED package: the digest skrun (github.com/domehahn/skrun internal/artifact DigestDirectory) binds
// to the directory it executes. skil and skrun are separate modules and share no code; the algorithm is implemented identically here and pinned
// on both sides by golden vectors (treedigest_test.go here, internal/artifact/treedigest_golden_test.go in skrun) that were produced by skrun's
// implementation. Any change on one side without the other fails the vector.
//
// Algorithm (skrun framing), over the regular files of the unpacked tree:
//
//	files   = relative slash paths, sorted bytewise
//	h       = sha256()
//	for each file:  h.write("path\x00" + rel + "\x00");  h.write(file bytes);  h.write("\x00end\x00")
//	digest  = "sha256:" + hex(h)
//
// Directories (including empty ones), modes, owners and timestamps are not part of the digest. Symlinks, hardlinks, devices and any other
// non-regular member make the package refuse to unpack (they are rejected, never skipped), as do absolute or escaping paths and case-colliding
// duplicates. The unpacked tree is the archive content with the conventional single packaging directory removed under the same rule skil uses
// when it loads an archive (normalizeArchiveRoot): every path shares one top-level directory and <dir>/SKILL.md exists.
func TreeDigest(archive string) (string, error) {
	files, err := rawArchiveFiles(archive)
	if err != nil {
		return "", err
	}
	return DigestFiles(files), nil
}

// RawFile is one regular file of an archive with its original (untranscoded) bytes.
type RawFile struct {
	Path string
	Data []byte
}

// DigestFiles applies the skrun framing to an in-memory file set (paths must already be the final relative slash paths).
func DigestFiles(files []RawFile) string {
	sorted := append([]RawFile(nil), files...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Path < sorted[j].Path })
	h := sha256.New()
	for _, f := range sorted {
		_, _ = io.WriteString(h, "path\x00"+f.Path+"\x00")
		_, _ = h.Write(f.Data)
		_, _ = io.WriteString(h, "\x00end\x00")
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

func rawArchiveFiles(path string) ([]RawFile, error) {
	lower := strings.ToLower(path)
	var files []RawFile
	var err error
	switch {
	case strings.HasSuffix(lower, ".tgz") || strings.HasSuffix(lower, ".tar.gz"):
		files, err = rawTGZ(path)
	case strings.HasSuffix(lower, ".zip"):
		files, err = rawZIP(path)
	default:
		return nil, errors.New("tree digest is defined for .tgz/.tar.gz/.zip packages only")
	}
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, errors.New("package contains no regular files")
	}
	return stripPackagingRoot(files), nil
}

// stripPackagingRoot is normalizeArchiveRoot on raw files: the same predicate, so skil's scan and the tree digest see the same tree.
func stripPackagingRoot(files []RawFile) []RawFile {
	prefix := ""
	hasEntrypoint := false
	for _, f := range files {
		slash := strings.IndexByte(f.Path, '/')
		if slash <= 0 {
			return files
		}
		current := f.Path[:slash]
		if prefix == "" {
			prefix = current
		} else if current != prefix {
			return files
		}
		if f.Path == prefix+"/SKILL.md" {
			hasEntrypoint = true
		}
	}
	if !hasEntrypoint {
		return files
	}
	out := make([]RawFile, len(files))
	for i, f := range files {
		out[i] = RawFile{Path: strings.TrimPrefix(f.Path, prefix+"/"), Data: f.Data}
	}
	return out
}

func rawTGZ(path string) ([]RawFile, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.Size() > MaxArchiveRaw {
		return nil, errors.New("archive exceeds compressed size limit")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return nil, fmt.Errorf("invalid gzip: %w", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	var files []RawFile
	var total int64
	seen := map[string]bool{}
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("invalid tar: %w", err)
		}
		if h.Typeflag == tar.TypeDir {
			continue
		}
		if h.Typeflag != tar.TypeReg && h.Typeflag != 0 {
			return nil, fmt.Errorf("non-regular archive member rejected: %s", h.Name)
		}
		name, err := safeArchivePath(h.Name)
		if err != nil {
			return nil, err
		}
		if seen[strings.ToLower(name)] {
			return nil, fmt.Errorf("duplicate or case-colliding archive path: %s", name)
		}
		seen[strings.ToLower(name)] = true
		if h.Size < 0 || h.Size > MaxFileSize {
			return nil, fmt.Errorf("archive member too large: %s", name)
		}
		total += h.Size
		if total > MaxTotalSize || len(files) >= MaxFiles {
			return nil, errors.New("archive resource limit exceeded")
		}
		data, err := io.ReadAll(io.LimitReader(tr, MaxFileSize+1))
		if err != nil || len(data) > MaxFileSize {
			return nil, fmt.Errorf("read archive member %s failed", name)
		}
		files = append(files, RawFile{Path: name, Data: data})
	}
	return files, nil
}

func rawZIP(path string) ([]RawFile, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.Size() > MaxArchiveRaw {
		return nil, errors.New("archive exceeds compressed size limit")
	}
	zr, err := zip.OpenReader(path)
	if err != nil {
		return nil, fmt.Errorf("invalid zip: %w", err)
	}
	defer zr.Close()
	if len(zr.File) > MaxFiles {
		return nil, errors.New("archive file count limit exceeded")
	}
	var files []RawFile
	var total uint64
	seen := map[string]bool{}
	for _, entry := range zr.File {
		if entry.FileInfo().IsDir() {
			continue
		}
		if entry.Mode()&os.ModeSymlink != 0 || !entry.Mode().IsRegular() {
			return nil, fmt.Errorf("non-regular archive member rejected: %s", entry.Name)
		}
		name, err := safeArchivePath(entry.Name)
		if err != nil {
			return nil, err
		}
		if seen[strings.ToLower(name)] {
			return nil, fmt.Errorf("duplicate or case-colliding archive path: %s", name)
		}
		seen[strings.ToLower(name)] = true
		if entry.UncompressedSize64 > MaxFileSize {
			return nil, fmt.Errorf("archive member too large: %s", name)
		}
		total += entry.UncompressedSize64
		if total > MaxTotalSize {
			return nil, errors.New("archive decompressed size limit exceeded")
		}
		rc, err := entry.Open()
		if err != nil {
			return nil, err
		}
		data, readErr := io.ReadAll(io.LimitReader(rc, MaxFileSize+1))
		_ = rc.Close()
		if readErr != nil || len(data) > MaxFileSize {
			return nil, fmt.Errorf("read archive member %s failed", name)
		}
		files = append(files, RawFile{Path: name, Data: data})
	}
	return files, nil
}

// UnpackedFiles returns the regular files of the unpacked package (the tree the digest is computed over) with their raw bytes.
func UnpackedFiles(archive string) ([]RawFile, error) { return rawArchiveFiles(archive) }
