package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bonjoski/ardent/internal/epvp"
)

func TestCLI_PolicyManifestAndValidate(t *testing.T) {
	t.Run("manifest emits valid PPMS v1 JSON", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := Run(context.Background(), []string{"policy", "manifest", "--json"}, nil, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("expected exit 0, got %d (stderr=%s)", code, stderr.String())
		}
		var doc map[string]any
		if err := json.Unmarshal(stdout.Bytes(), &doc); err != nil {
			t.Fatalf("invalid manifest JSON: %v", err)
		}
		if doc["tool"] != "ardent" || doc["manifest_version"] != "1.0" || doc["epvp_version"] != "1.0" || doc["category"] != "observability" {
			t.Fatalf("unexpected manifest header: %+v", doc)
		}
	})

	t.Run("validate accepts valid stdin payload", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		in := strings.NewReader(`{"protocol_version":"1.0","tool":"ardent","policy":{"require_sandbox":true,"max_parallel_workers":2,"allowed_model_prefixes":["ollama/","mlx/"]}}`)
		code := Run(context.Background(), []string{"policy", "validate", "--stdin"}, in, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("expected exit 0, got %d (stdout=%s stderr=%s)", code, stdout.String(), stderr.String())
		}
		var resp epvp.Response
		if err := json.Unmarshal(stdout.Bytes(), &resp); err != nil || !resp.Valid {
			t.Fatalf("expected valid EPVP response, got err=%v resp=%+v", err, resp)
		}
	})

	t.Run("validate fails closed on invalid policy", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		in := strings.NewReader(`{"protocol_version":"1.0","tool":"ardent","policy":{"require_sandbox":true,"max_parallel_workers":99}}`)
		code := Run(context.Background(), []string{"policy", "validate", "--stdin"}, in, &stdout, &stderr)
		if code != 1 {
			t.Fatalf("expected exit 1, got %d", code)
		}
		var resp epvp.Response
		if err := json.Unmarshal(stdout.Bytes(), &resp); err != nil || resp.Valid || len(resp.Errors) == 0 {
			t.Fatalf("expected invalid EPVP response with errors, got err=%v resp=%+v", err, resp)
		}
	})

	t.Run("validate rejects missing --stdin or positional argv smuggling", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := Run(context.Background(), []string{"policy", "validate", `{"policy":{}}`}, strings.NewReader(""), &stdout, &stderr)
		if code != 2 {
			t.Fatalf("expected exit 2 (usage), got %d", code)
		}
	})
}

func TestCLI_StartupPolicyFailClosedAndEnforcement(t *testing.T) {
	t.Run("malformed BONJOSKI_POLICY_ARDENT fails closed at startup", func(t *testing.T) {
		t.Setenv("BONJOSKI_POLICY_ARDENT", `{"require_sandbox":true,"evil":1}`)
		var stdout, stderr bytes.Buffer
		code := Run(context.Background(), []string{"list", "--json"}, nil, &stdout, &stderr)
		if code != 1 {
			t.Fatalf("expected exit 1, got %d (stderr=%q)", code, stderr.String())
		}
		if !strings.Contains(stderr.String(), "BONJOSKI_POLICY_ARDENT") {
			t.Fatalf("expected BONJOSKI_POLICY_ARDENT error, got %q", stderr.String())
		}
	})

	t.Run("oversized BONJOSKI_POLICY_ARDENT fails closed at startup", func(t *testing.T) {
		t.Setenv("BONJOSKI_POLICY_ARDENT", strings.Repeat("a", epvp.MaxEnvPolicyBytes+16))
		var stdout, stderr bytes.Buffer
		code := Run(context.Background(), []string{"version"}, nil, &stdout, &stderr)
		if code != 1 {
			t.Fatalf("expected exit 1, got %d (stderr=%q)", code, stderr.String())
		}
	})

	t.Run("enforces max_parallel_workers and allowed_model_prefixes on validate", func(t *testing.T) {
		examplePath := filepath.Join("..", "..", "examples", "eval.yaml")

		t.Setenv("BONJOSKI_POLICY_ARDENT", `{"require_sandbox":true,"max_parallel_workers":1}`)
		var stdout, stderr bytes.Buffer
		code := Run(context.Background(), []string{"validate", examplePath, "--json"}, nil, &stdout, &stderr)
		if code != 1 || !strings.Contains(stdout.String(), "max_parallel_workers") {
			t.Fatalf("expected max_parallel_workers policy failure, got code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
		}

		// Valid policy matching examples/eval.yaml succeeds.
		t.Setenv("BONJOSKI_POLICY_ARDENT", `{"require_sandbox":true,"max_parallel_workers":2,"allowed_model_prefixes":["ollama/"]}`)
		stdout.Reset()
		stderr.Reset()
		code = Run(context.Background(), []string{"validate", examplePath, "--json"}, nil, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("expected valid policy validate to succeed, got code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
		}

		// Restrictive prefix rejects qwen2.5-coder:14b candidate in examples/eval.yaml.
		t.Setenv("BONJOSKI_POLICY_ARDENT", `{"require_sandbox":true,"allowed_model_prefixes":["ollama/gemma3:"]}`)
		stdout.Reset()
		stderr.Reset()
		code = Run(context.Background(), []string{"validate", examplePath}, nil, &stdout, &stderr)
		if code != 1 || !strings.Contains(stderr.String(), "allowed_model_prefixes") {
			t.Fatalf("expected allowed_model_prefixes rejection, got code=%d stderr=%q", code, stderr.String())
		}
	})

	t.Run("enforces policy limits on run before opening store", func(t *testing.T) {
		dir := t.TempDir()
		suitePath := filepath.Join(dir, "eval.yaml")
		suiteYAML := `version: 1
name: "policy-run-check"
repo: "."
base_ref: "HEAD"
sandbox: "aegisbox"
timeout_sec: 120
workers: 2
attempts: 3
candidates:
  - id: "c1"
    provider: "ollama"
    model: "gemma3:12b"
tasks:
  - id: "t1"
    prompt: "fix bug"
    grader:
      type: "command"
      allowlisted_cmd: ["true"]
`
		if err := os.WriteFile(suitePath, []byte(suiteYAML), 0o600); err != nil {
			t.Fatal(err)
		}

		t.Setenv("BONJOSKI_POLICY_ARDENT", `{"require_sandbox":true,"max_attempts_per_case":1}`)
		var stdout, stderr bytes.Buffer
		code := Run(context.Background(), []string{"run", suitePath, "--attempts", "2"}, nil, &stdout, &stderr)
		if code != 1 || !strings.Contains(stderr.String(), "max_attempts_per_case") {
			t.Fatalf("expected max_attempts_per_case failure, got code=%d stderr=%q", code, stderr.String())
		}
	})
}
