package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/domehahn/skil/schemas"
)

// `skil eval` used to write "violations": null for a run without violations; its own schema (eval-result-v1) requires an array, so the result of a
// clean run was rejected by `skil evidence build --eval-result`.
func TestEvalResultOfACleanRunValidatesAgainstItsOwnSchema(t *testing.T) {
	out := filepath.Join(t.TempDir(), "eval-result.json")
	var stdout, stderr bytes.Buffer
	if code := New(&stdout, &stderr).Run(context.Background(), []string{"eval", fixture(t, "example"), "--runtime", "mock", "--output", out}); code != ExitOK {
		t.Fatalf("eval: %d %s", code, stderr.String())
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "null") {
		t.Fatalf("eval result contains null:\n%s", data)
	}
	if err := schemas.ValidateYAML("eval-result-v1.schema.json", data); err != nil {
		t.Fatalf("skil eval wrote a result its own schema rejects: %v", err)
	}
	if !strings.Contains(string(data), `"violations": []`) {
		t.Fatalf("a run without violations must carry an empty array:\n%s", data)
	}
}
