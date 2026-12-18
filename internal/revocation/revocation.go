// Package revocation is skil's local revocation registry. It fails closed: a registry that is missing, unreadable, malformed or (when the caller
// requires freshness) stale is an error, never "nothing is revoked". A registry is created explicitly (Init, `skil revoke init`) or by the
// first revocation (RevokeDigest).
package revocation

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

// RegistryVersion is the only registry version this code reads.
const RegistryVersion = 1

// ErrRegistryMissing is returned when the registry file does not exist. A missing registry is unknown revocation state, not an empty one.
var ErrRegistryMissing = errors.New("revocation registry is missing: revocation state is unknown (create an empty registry explicitly with `skil revoke init`)")

// ErrRegistryStale is returned when a caller requires a fresh registry and this one is older than allowed or carries no updated_at.
var ErrRegistryStale = errors.New("revocation registry is stale: revocation state is unknown")

type RevocationEntry struct {
	Digest    string    `json:"digest"`
	Reason    string    `json:"reason"`
	RevokedAt time.Time `json:"revoked_at"`
}

type RevocationRegistry struct {
	Version int               `json:"version"`
	Revoked []RevocationEntry `json:"revoked"`
	// UpdatedAt is the time the registry was last written (or confirmed current by its publisher). Freshness checks rest on it.
	UpdatedAt time.Time `json:"updated_at,omitzero"`
}

// CheckOptions controls a revocation check.
type CheckOptions struct {
	// MaxAge > 0 requires UpdatedAt within MaxAge of Now (a registry without updated_at is stale).
	MaxAge time.Duration
	Now    time.Time
}

// LoadRegistry reads the registry strictly: missing (ErrRegistryMissing), unreadable, malformed, unknown members, trailing data or an unknown
// version are errors.
func LoadRegistry(path string) (RevocationRegistry, error) {
	data, err := os.ReadFile(filepath.Clean(path))
	if errors.Is(err, os.ErrNotExist) {
		return RevocationRegistry{}, fmt.Errorf("%s: %w", path, ErrRegistryMissing)
	}
	if err != nil {
		return RevocationRegistry{}, fmt.Errorf("read revocation file: %w", err)
	}
	var reg RevocationRegistry
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&reg); err != nil {
		return RevocationRegistry{}, fmt.Errorf("parse revocation registry: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return RevocationRegistry{}, errors.New("parse revocation registry: trailing data")
	}
	if reg.Version != RegistryVersion {
		return RevocationRegistry{}, fmt.Errorf("unsupported revocation registry version %d", reg.Version)
	}
	for i, e := range reg.Revoked {
		if e.Digest == "" {
			return RevocationRegistry{}, fmt.Errorf("revocation entry %d has no digest", i)
		}
	}
	return reg, nil
}

// CheckFresh enforces CheckOptions.MaxAge.
func (r RevocationRegistry) CheckFresh(opts CheckOptions) error {
	if opts.MaxAge <= 0 {
		return nil
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	if r.UpdatedAt.IsZero() {
		return fmt.Errorf("%w: it carries no updated_at", ErrRegistryStale)
	}
	if r.UpdatedAt.After(now.Add(5 * time.Minute)) {
		return fmt.Errorf("%w: updated_at %s lies in the future", ErrRegistryStale, r.UpdatedAt.UTC().Format(time.RFC3339))
	}
	if now.Sub(r.UpdatedAt) > opts.MaxAge {
		return fmt.Errorf("%w: updated %s ago, at most %s allowed", ErrRegistryStale, now.Sub(r.UpdatedAt).Round(time.Second), opts.MaxAge)
	}
	return nil
}

// SaveRegistry writes the registry atomically and stamps updated_at.
func SaveRegistry(path string, reg RevocationRegistry) error {
	cleanPath := filepath.Clean(path)
	if err := os.MkdirAll(filepath.Dir(cleanPath), 0o755); err != nil {
		return fmt.Errorf("create registry dir: %w", err)
	}
	if reg.Version == 0 {
		reg.Version = RegistryVersion
	}
	if reg.Revoked == nil {
		reg.Revoked = []RevocationEntry{}
	}
	reg.UpdatedAt = time.Now().UTC().Truncate(time.Second)
	data, err := json.MarshalIndent(reg, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal revocation registry: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(cleanPath), ".revocations-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), cleanPath)
}

// Init creates an empty registry. It refuses to overwrite an existing one.
func Init(path string) error {
	if _, err := os.Lstat(path); err == nil {
		return fmt.Errorf("revocation registry %s already exists", path)
	}
	return SaveRegistry(path, RevocationRegistry{Version: RegistryVersion})
}

// RevokeDigest adds a revocation. It creates the registry when it does not exist yet (adding a revocation can never fail open).
func RevokeDigest(path, digest, reason string) error {
	if digest == "" {
		return errors.New("a revocation needs a digest")
	}
	reg, err := LoadRegistry(path)
	if errors.Is(err, ErrRegistryMissing) {
		reg, err = RevocationRegistry{Version: RegistryVersion}, nil
	}
	if err != nil {
		return err
	}
	for _, entry := range reg.Revoked {
		if entry.Digest == digest {
			return nil // Already revoked
		}
	}
	reg.Revoked = append(reg.Revoked, RevocationEntry{Digest: digest, Reason: reason, RevokedAt: time.Now().UTC()})
	return SaveRegistry(path, reg)
}

// IsRevoked checks a digest without a freshness requirement. A missing or unreadable registry is an error.
func IsRevoked(path, digest string) (bool, string, error) {
	return IsRevokedWithOptions(path, digest, CheckOptions{})
}

// IsRevokedWithOptions checks a digest; it fails closed on a missing, malformed or stale registry.
func IsRevokedWithOptions(path, digest string, opts CheckOptions) (bool, string, error) {
	reg, err := LoadRegistry(path)
	if err != nil {
		return false, "", err
	}
	if err := reg.CheckFresh(opts); err != nil {
		return false, "", err
	}
	for _, entry := range reg.Revoked {
		if entry.Digest == digest {
			return true, entry.Reason, nil
		}
	}
	return false, "", nil
}
