package artifact

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/domehahn/skil/pkg/skil"
)

const (
	MaxFiles      = 10_000
	MaxFileSize   = 4 << 20
	MaxTotalSize  = 100 << 20
	MaxArchiveRaw = 100 << 20
	MaxIgnoreSize = 64 << 10
)

var ErrRemoteUnsupported = errors.New("remote sources are disabled in this build; clone explicitly into a trusted staging directory")

type Options struct {
	Exclude []string
}

func Load(source string, opts Options) (skil.Artifact, error) {
	if isRemote(source) {
		return skil.Artifact{}, ErrRemoteUnsupported
	}
	info, err := os.Lstat(source)
	if err != nil {
		return skil.Artifact{}, fmt.Errorf("open source: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return skil.Artifact{}, errors.New("top-level symlink sources are not allowed")
	}
	var files []skil.File
	var skipped []skil.Diagnostic
	switch {
	case info.IsDir():
		files, skipped, err = loadDir(source, opts)
	case strings.HasSuffix(strings.ToLower(source), ".zip"):
		files, err = loadZIP(source)
	case strings.HasSuffix(strings.ToLower(source), ".tgz") || strings.HasSuffix(strings.ToLower(source), ".tar.gz"):
		files, err = loadTGZ(source)
	default:
		files, err = loadSingle(source)
	}
	if err != nil {
		return skil.Artifact{}, err
	}
	if len(files) == 0 {
		return skil.Artifact{}, errors.New("source contains no scannable regular files")
	}
	// Nested Artifact Virtualization: a .zip/.docx/.xlsx/.pptx/... found as
	// a regular file inside the artifact is itself bounded-expanded and
	// added as additional files with a provenance path — see
	// internal/artifact/nested.go's package doc for the full bounds. This
	// runs for every source kind (directory, zip/tgz package, single file)
	// uniformly, since it operates on whatever files were already loaded.
	nested, loadDiagnostics := VirtualizeNestedContainers(files)
	loadDiagnostics = append(skipped, loadDiagnostics...)
	files = append(files, nested...)
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	h := sha256.New()
	for _, file := range files {
		_, _ = io.WriteString(h, file.Path+"\x00"+file.SHA256+"\n")
	}
	name := filepath.Base(filepath.Clean(source))
	if info.IsDir() {
		name = filepath.Base(source)
	}
	packageDigest := ""
	if !info.IsDir() {
		packageDigest, err = fileDigest(source)
		if err != nil {
			return skil.Artifact{}, err
		}
	}
	return skil.Artifact{
		Name: name, Source: source, Digest: hex.EncodeToString(h.Sum(nil)), PackageDigest: packageDigest,
		Files: files, Timestamp: time.Now().UTC(), LoadDiagnostics: loadDiagnostics,
	}, nil
}

func fileDigest(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, MaxArchiveRaw+1)); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func loadSingle(path string) ([]skil.File, error) {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("input is not a regular file")
	}
	if info.Size() > MaxFileSize {
		return nil, fmt.Errorf("file exceeds %d-byte limit", MaxFileSize)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return []skil.File{newFile(filepath.Base(path), data, info.Mode()&0o111 != 0)}, nil
}

// loadDir loads a skill directory. Symlinks and other non-regular entries are never followed or read; each one is reported as a load
// diagnostic (they are not part of the tree a package of this directory may contain, and DirectoryTreeDigest refuses them).
func loadDir(root string, opts Options) ([]skil.File, []skil.Diagnostic, error) {
	var files []skil.File
	var skipped []skil.Diagnostic
	var total int64
	lowerSeen := map[string]string{}
	ingestor, err := NewSecureIngestor(root)
	if err != nil {
		return nil, nil, fmt.Errorf("secure ingestor init: %w", err)
	}
	ignorePatterns, err := loadIgnorePatterns(root)
	if err != nil {
		return nil, nil, err
	}
	patterns := append(append([]string(nil), opts.Exclude...), ignorePatterns...)
	err = filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if rel == "." {
			return nil
		}
		if rel == ".git" || strings.HasPrefix(rel, ".git/") ||
			(rel != ".skilignore" && excluded(rel, patterns)) {
			if entry.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			skipped = append(skipped, skil.Diagnostic{Component: "artifact", Level: "warning",
				Message: fmt.Sprintf("symlink %s was not followed and not scanned; a skill package must not contain symlinks", rel)})
			return nil
		}
		if !info.Mode().IsRegular() {
			skipped = append(skipped, skil.Diagnostic{Component: "artifact", Level: "warning",
				Message: fmt.Sprintf("non-regular entry %s (%s) was not read and not scanned", rel, info.Mode().Type())})
			return nil
		}
		if info.Size() > MaxFileSize {
			return fmt.Errorf("%s exceeds per-file limit", rel)
		}
		if len(files) >= MaxFiles {
			return errors.New("file count limit exceeded")
		}
		total += info.Size()
		if total > MaxTotalSize {
			return errors.New("total decompressed size limit exceeded")
		}
		lower := strings.ToLower(rel)
		if prior, ok := lowerSeen[lower]; ok && prior != rel {
			return fmt.Errorf("case-colliding paths: %s and %s", prior, rel)
		}
		lowerSeen[lower] = rel
		data, statInfo, err := ingestor.ReadFileSafely(rel, MaxFileSize)
		if err != nil {
			return err
		}
		files = append(files, newFile(rel, data, statInfo.Mode()&0o111 != 0))
		return nil
	})
	return files, skipped, err
}

func loadIgnorePatterns(root string) ([]string, error) {
	path := filepath.Join(root, ".skilignore")
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read .skilignore: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, errors.New(".skilignore must be a regular file, not a symlink")
	}
	if info.Size() > MaxIgnoreSize {
		return nil, fmt.Errorf(".skilignore exceeds %d-byte limit", MaxIgnoreSize)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read .skilignore: %w", err)
	}
	var patterns []string
	for lineNumber, line := range strings.Split(string(data), "\n") {
		pattern := strings.TrimSpace(line)
		if pattern == "" || strings.HasPrefix(pattern, "#") {
			continue
		}
		if strings.HasPrefix(pattern, "!") {
			return nil, fmt.Errorf(".skilignore:%d: negated patterns are not supported", lineNumber+1)
		}
		pattern = strings.TrimPrefix(filepath.ToSlash(pattern), "/")
		clean := filepath.ToSlash(filepath.Clean(pattern))
		if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") ||
			filepath.IsAbs(pattern) || strings.ContainsRune(pattern, '\x00') {
			return nil, fmt.Errorf(".skilignore:%d: unsafe pattern %q", lineNumber+1, pattern)
		}
		patterns = append(patterns, pattern)
	}
	return patterns, nil
}

// loadZIP and loadTGZ read a package through the same conforming reader as the tree digest (skillspec docs/tree-digest.md, treedigest.go), so
// the files skil scans are exactly the tree that is digested, signed and executed: every input the tree digest refuses is refused here too,
// and the single packaging directory is already removed.
func loadZIP(path string) ([]skil.File, error) { return loadArchive(path) }

func loadTGZ(path string) ([]skil.File, error) { return loadArchive(path) }

func loadArchive(path string) ([]skil.File, error) {
	raw, err := archiveTree(path, DefaultLimits())
	if err != nil {
		return nil, err
	}
	files := make([]skil.File, 0, len(raw))
	for _, f := range raw {
		files = append(files, newFile(f.Path, f.Data, f.Executable))
	}
	return files, nil
}

func safeArchivePath(name string) (string, error) {
	name = filepath.ToSlash(name)
	clean := filepath.ToSlash(filepath.Clean(name))
	if clean == "." || strings.HasPrefix(clean, "../") || clean == ".." ||
		strings.HasPrefix(clean, "/") || filepath.IsAbs(name) || strings.ContainsRune(name, '\x00') {
		return "", fmt.Errorf("unsafe archive path: %q", name)
	}
	return clean, nil
}

func newFile(path string, data []byte, executable bool) skil.File {
	// SHA256 is the digest of the original, untranscoded bytes — computed
	// before canonicalizeText runs, so content-addressing and attestation
	// digests are unaffected by any text transcoding below.
	sum := sha256.Sum256(data)
	canonical, encoding := canonicalizeText(data)
	return skil.File{
		Path: filepath.ToSlash(path), Data: canonical, SHA256: hex.EncodeToString(sum[:]),
		Executable: executable, Encoding: encoding,
	}
}

func excluded(path string, patterns []string) bool {
	for _, pattern := range patterns {
		pattern = strings.TrimSuffix(filepath.ToSlash(pattern), "/**")
		if path == pattern || strings.HasPrefix(path, pattern+"/") {
			return true
		}
		if ok, _ := filepath.Match(pattern, path); ok {
			return true
		}
	}
	return false
}

func isRemote(source string) bool {
	lower := strings.ToLower(source)
	return strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") ||
		strings.HasPrefix(lower, "git://") || strings.HasPrefix(lower, "ssh://") ||
		strings.HasPrefix(lower, "file://")
}
