package zkproof

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestZKProofGeneratesAndVerifiesCommitment(t *testing.T) {
	tempDir := t.TempDir()

	skillFile := filepath.Join(tempDir, "SKILL.md")
	if err := os.WriteFile(skillFile, []byte("# Safe Proprietary Skill\n\nThis is proprietary code.\n"), 0644); err != nil {
		t.Fatal(err)
	}

	proof, err := GenerateZKProof(context.Background(), tempDir)
	if err != nil {
		t.Fatalf("GenerateZKProof failed: %v", err)
	}

	if !proof.IsProved {
		t.Fatalf("expected ZK proof to be proved for safe skill")
	}

	// The commitment is unsigned and anyone can forge is_proved=true: verification fails closed (it used to succeed for any such JSON).
	if VerifyZKProof(proof) {
		t.Fatalf("an unsigned commitment must never verify")
	}
	if VerifyZKProof(ZKProofCommitment{Version: 1, IsProved: true, ControlCommit: "zk:commit:sha256:forged"}) {
		t.Fatalf("a forged commitment verified")
	}
}
