package revocation

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRevocationRegistryAddsAndChecksRevokedDigest(t *testing.T) {
	tempDir := t.TempDir()
	regPath := filepath.Join(tempDir, "revocations.json")

	digest := "sha256:1111111111111111111111111111111111111111111111111111111111111111"

	// A missing registry is unknown revocation state (it used to mean "nothing is revoked"); the registry is created explicitly.
	if _, _, err := IsRevoked(regPath, digest); !errors.Is(err, ErrRegistryMissing) {
		t.Fatalf("missing registry must fail closed, got %v", err)
	}
	if err := Init(regPath); err != nil {
		t.Fatal(err)
	}
	revoked, _, err := IsRevoked(regPath, digest)
	if err != nil {
		t.Fatalf("IsRevoked failed: %v", err)
	}
	if revoked {
		t.Fatalf("expected digest to not be revoked initially")
	}

	if err := RevokeDigest(regPath, digest, "Zero-day vulnerability discovered"); err != nil {
		t.Fatalf("RevokeDigest failed: %v", err)
	}

	revoked, reason, err := IsRevoked(regPath, digest)
	if err != nil {
		t.Fatalf("IsRevoked failed: %v", err)
	}
	if !revoked {
		t.Fatalf("expected digest to be revoked after RevokeDigest call")
	}
	if reason != "Zero-day vulnerability discovered" {
		t.Fatalf("unexpected revocation reason: %s", reason)
	}
}

func TestRevocationFailsClosed(t *testing.T) {
	dir := t.TempDir()
	digest := "sha256:" + strings.Repeat("2", 64)
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	for name, body := range map[string]string{
		"malformed.json": `{"version":1,"revoked":[`,
		"unknown.json":   `{"version":1,"revoked":[],"allow_all":true}`,
		"version.json":   `{"version":2,"revoked":[]}`,
		"noversion.json": `{"revoked":[]}`,
		"trailing.json":  `{"version":1,"revoked":[]} {}`,
		"nodigest.json":  `{"version":1,"revoked":[{"reason":"x"}]}`,
	} {
		if _, _, err := IsRevoked(write(name, body), digest); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if Init(write("exists.json", `{"version":1,"revoked":[]}`)) == nil {
		t.Error("Init overwrote an existing registry")
	}
	now := time.Now()
	old := write("old.json", `{"version":1,"revoked":[],"updated_at":"`+now.Add(-48*time.Hour).UTC().Format(time.RFC3339)+`"}`)
	if _, _, err := IsRevokedWithOptions(old, digest, CheckOptions{MaxAge: 24 * time.Hour, Now: now}); !errors.Is(err, ErrRegistryStale) {
		t.Errorf("stale registry: %v", err)
	}
	if _, _, err := IsRevokedWithOptions(old, digest, CheckOptions{MaxAge: 72 * time.Hour, Now: now}); err != nil {
		t.Errorf("fresh enough registry refused: %v", err)
	}
	undated := write("undated.json", `{"version":1,"revoked":[]}`)
	if _, _, err := IsRevokedWithOptions(undated, digest, CheckOptions{MaxAge: time.Hour, Now: now}); !errors.Is(err, ErrRegistryStale) {
		t.Errorf("registry without updated_at accepted under a freshness requirement: %v", err)
	}
	future := write("future.json", `{"version":1,"revoked":[],"updated_at":"`+now.Add(time.Hour).UTC().Format(time.RFC3339)+`"}`)
	if _, _, err := IsRevokedWithOptions(future, digest, CheckOptions{MaxAge: 24 * time.Hour, Now: now}); !errors.Is(err, ErrRegistryStale) {
		t.Errorf("future updated_at accepted: %v", err)
	}
	fresh := filepath.Join(dir, "fresh.json")
	if err := RevokeDigest(fresh, digest, "test"); err != nil {
		t.Fatal(err)
	}
	if revoked, _, err := IsRevokedWithOptions(fresh, digest, CheckOptions{MaxAge: time.Minute}); err != nil || !revoked {
		t.Errorf("fresh registry: revoked=%v err=%v", revoked, err)
	}
}
