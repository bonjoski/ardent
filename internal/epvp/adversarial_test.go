package epvp

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/bonjoski/ardent/internal/suite"
	"github.com/bonjoski/ardent/pkg/version"
)

func TestManifest_ParityWithRepoRootAndVersion(t *testing.T) {
	rootBytes, err := os.ReadFile(filepath.Join("..", "..", "policy.manifest.json"))
	if err != nil {
		t.Fatalf("failed reading repo-root policy.manifest.json: %v", err)
	}
	embedded := ManifestBytes()
	if !bytes.Equal(bytes.TrimSpace(rootBytes), bytes.TrimSpace(embedded)) {
		t.Fatalf("embedded internal/epvp/policy.manifest.json drifted from repo-root policy.manifest.json")
	}

	var doc map[string]any
	if err := json.Unmarshal(embedded, &doc); err != nil {
		t.Fatalf("manifest is not valid JSON: %v", err)
	}
	if doc["manifest_version"] != "1.0" || doc["epvp_version"] != "1.0" {
		t.Fatalf("unexpected manifest/epvp version: %+v", doc)
	}
	if doc["tool"] != ToolName {
		t.Fatalf("expected tool %q, got %v", ToolName, doc["tool"])
	}
	if doc["category"] != "observability" {
		t.Fatalf("expected category observability, got %v", doc["category"])
	}
	if doc["version"] != version.Version {
		t.Fatalf("manifest version %q != pkg/version.Version %q", doc["version"], version.Version)
	}

	defaults, ok := doc["defaults"].(map[string]any)
	if !ok {
		t.Fatalf("missing defaults map in manifest")
	}
	for _, profileName := range []string{"baseline", "hardened"} {
		rawDef, err := json.Marshal(defaults[profileName])
		if err != nil {
			t.Fatalf("marshal default %s: %v", profileName, err)
		}
		errs, _ := ValidatePolicyBlock(rawDef)
		if len(errs) > 0 {
			t.Fatalf("default profile %q failed validation: %+v", profileName, errs)
		}
	}

	rawText := string(embedded)
	if strings.Contains(rawText, "file://") || strings.Contains(rawText, "/Users/") {
		t.Fatalf("public manifest must not embed local workstation paths")
	}
}

func TestValidate_ValidBaselineAndHardened(t *testing.T) {
	req := `{"protocol_version":"1.0","tool":"ardent","policy":{"require_sandbox":true,"max_parallel_workers":2,"max_attempts_per_case":5,"case_timeout_seconds":120,"allow_network_egress":false,"allowed_model_prefixes":["ollama/","mlx/"]}}`
	resp := ValidateReader(strings.NewReader(req))
	if !resp.Valid || len(resp.Errors) != 0 {
		t.Fatalf("expected valid response, got %+v", resp)
	}
}

func TestValidate_AdversarialVectors(t *testing.T) {
	cases := []struct {
		name     string
		payload  string
		wantCode string
	}{
		{
			name:     "empty input",
			payload:  "   ",
			wantCode: "EMPTY_INPUT",
		},
		{
			name:     "malformed json",
			payload:  `{"protocol_version":"1.0"`,
			wantCode: "MALFORMED_JSON",
		},
		{
			name:     "trailing json smuggling",
			payload:  `{"protocol_version":"1.0","tool":"ardent","policy":{"require_sandbox":true}}{"extra":1}`,
			wantCode: "TRAILING_DATA",
		},
		{
			name:     "unknown envelope field",
			payload:  `{"protocol_version":"1.0","tool":"ardent","evil":true,"policy":{"require_sandbox":true}}`,
			wantCode: "MALFORMED_JSON",
		},
		{
			name:     "wrong protocol version",
			payload:  `{"protocol_version":"2.0","tool":"ardent","policy":{"require_sandbox":true}}`,
			wantCode: "UNSUPPORTED_PROTOCOL",
		},
		{
			name:     "spoofed tool name",
			payload:  `{"protocol_version":"1.0","tool":"dustbringer","policy":{"require_sandbox":true}}`,
			wantCode: "TOOL_MISMATCH",
		},
		{
			name:     "null policy",
			payload:  `{"protocol_version":"1.0","tool":"ardent","policy":null}`,
			wantCode: "REQUIRED_FIELD",
		},
		{
			name:     "missing required field",
			payload:  `{"protocol_version":"1.0","tool":"ardent","policy":{"max_parallel_workers":2}}`,
			wantCode: "REQUIRED_FIELD",
		},
		{
			name:     "unknown policy property fail-closed",
			payload:  `{"protocol_version":"1.0","tool":"ardent","policy":{"require_sandbox":true,"bypass_grader":true}}`,
			wantCode: "UNKNOWN_FIELD",
		},
		{
			name:     "boolean type confusion",
			payload:  `{"protocol_version":"1.0","tool":"ardent","policy":{"require_sandbox":"true"}}`,
			wantCode: "INVALID_TYPE",
		},
		{
			name:     "max_parallel_workers float rejection",
			payload:  `{"protocol_version":"1.0","tool":"ardent","policy":{"require_sandbox":true,"max_parallel_workers":2.5}}`,
			wantCode: "INVALID_TYPE",
		},
		{
			name:     "max_parallel_workers below min",
			payload:  `{"protocol_version":"1.0","tool":"ardent","policy":{"require_sandbox":true,"max_parallel_workers":0}}`,
			wantCode: "OUT_OF_RANGE",
		},
		{
			name:     "max_parallel_workers above max",
			payload:  `{"protocol_version":"1.0","tool":"ardent","policy":{"require_sandbox":true,"max_parallel_workers":16}}`,
			wantCode: "OUT_OF_RANGE",
		},
		{
			name:     "max_attempts_per_case above max",
			payload:  `{"protocol_version":"1.0","tool":"ardent","policy":{"require_sandbox":true,"max_attempts_per_case":999}}`,
			wantCode: "OUT_OF_RANGE",
		},
		{
			name:     "case_timeout_seconds above max",
			payload:  `{"protocol_version":"1.0","tool":"ardent","policy":{"require_sandbox":true,"case_timeout_seconds":99999}}`,
			wantCode: "OUT_OF_RANGE",
		},
		{
			name:     "allowed_model_prefixes shell injection rejected",
			payload:  `{"protocol_version":"1.0","tool":"ardent","policy":{"require_sandbox":true,"allowed_model_prefixes":["ollama/;rm -rf /"]}}`,
			wantCode: "INVALID_VALUE",
		},
		{
			name:     "allowed_model_prefixes control char rejected",
			payload:  `{"protocol_version":"1.0","tool":"ardent","policy":{"require_sandbox":true,"allowed_model_prefixes":["ollama/\nfoo"]}}`,
			wantCode: "INVALID_VALUE",
		},
		{
			name:     "duplicate policy key rejected",
			payload:  `{"protocol_version":"1.0","tool":"ardent","policy":{"require_sandbox":false,"require_sandbox":true}}`,
			wantCode: "MALFORMED_JSON",
		},
		{
			name:     "case-mismatched envelope key rejected",
			payload:  `{"PROTOCOL_VERSION":"1.0","tool":"ardent","policy":{"require_sandbox":true}}`,
			wantCode: "MALFORMED_JSON",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp := ValidateReader(strings.NewReader(tc.payload))
			if resp.Valid {
				t.Fatalf("expected invalid response for %q, got valid", tc.name)
			}
			found := false
			for _, e := range resp.Errors {
				if e.Code == tc.wantCode {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("expected error code %q, got %+v", tc.wantCode, resp.Errors)
			}
		})
	}
}

func TestEPVP_ErrorMessagesNeverEchoRawPolicyValues(t *testing.T) {
	sentinelSecret := "SENSITIVE_MODEL_PREFIX_9911!"
	payload := `{"protocol_version":"1.0","tool":"ardent","policy":{"require_sandbox":true,"allowed_model_prefixes":["` + sentinelSecret + `"]}}`
	resp := ValidateReader(strings.NewReader(payload))
	if resp.Valid {
		t.Fatalf("expected invalid response")
	}
	rawResp, _ := json.Marshal(resp)
	if strings.Contains(string(rawResp), sentinelSecret) {
		t.Fatalf("EPVP error message leaked raw policy value: %s", string(rawResp))
	}

	_, _, err := LoadFromEnvValue(`{"require_sandbox":true,"allowed_model_prefixes":["`+sentinelSecret+`"]}`, true)
	if err == nil || strings.Contains(err.Error(), sentinelSecret) {
		t.Fatalf("LoadFromEnvValue error leaked raw policy value or succeeded unexpectedly: %v", err)
	}
}

func TestLoadFromEnv_FailClosedAndUnsetDefaults(t *testing.T) {
	pol, active, err := LoadFromEnvValue("", false)
	if err != nil || active {
		t.Fatalf("unset env should succeed with active=false, got active=%t err=%v", active, err)
	}
	if !pol.RequireSandbox || pol.MaxParallelWorkers != 2 || pol.MaxAttemptsPerCase != 5 || pol.CaseTimeoutSeconds != 120 || pol.AllowNetworkEgress {
		t.Fatalf("unexpected default policy: %+v", pol)
	}

	cases := []struct {
		name string
		raw  string
	}{
		{name: "empty set", raw: "   "},
		{name: "oversized >64KiB", raw: `{"require_sandbox":true,"allowed_model_prefixes":["` + strings.Repeat("A", MaxEnvPolicyBytes) + `"]}`},
		{name: "malformed json", raw: `{"require_sandbox":`},
		{name: "unknown key", raw: `{"require_sandbox":true,"evil":1}`},
		{name: "missing required", raw: `{"max_parallel_workers":2}`},
		{name: "trailing token", raw: `{"require_sandbox":true}{}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, active, err := LoadFromEnvValue(tc.raw, true)
			if !active || !errors.Is(err, ErrPolicyInvalid) {
				t.Fatalf("expected ErrPolicyInvalid for %s, got active=%t err=%v", tc.name, active, err)
			}
		})
	}
}

func TestPolicy_EnforceSuite(t *testing.T) {
	baseSuite := func() *suite.Suite {
		return &suite.Suite{
			Version:    1,
			Name:       "test-suite",
			Repo:       ".",
			BaseRef:    "HEAD",
			Sandbox:    "aegisbox",
			Workers:    2,
			Attempts:   3,
			TimeoutSec: 60,
			Candidates: []suite.Candidate{
				{ID: "c1", Provider: "ollama", Model: "gemma3:12b"},
			},
			Tasks: []suite.Task{
				{ID: "t1", Prompt: "fix bug", Grader: suite.GraderConfig{Type: "command", AllowlistedCmd: []string{"true"}}},
			},
		}
	}

	pol := DefaultPolicy()
	if err := pol.EnforceSuite(baseSuite(), 0, 0, 0); err != nil {
		t.Fatalf("baseline suite should pass default policy: %v", err)
	}

	t.Run("workers limit enforced", func(t *testing.T) {
		if err := pol.EnforceSuite(baseSuite(), 4, 0, 0); !errors.Is(err, ErrPolicyViolation) {
			t.Fatalf("expected ErrPolicyViolation for workers override=4, got %v", err)
		}
	})

	t.Run("attempts limit enforced", func(t *testing.T) {
		if err := pol.EnforceSuite(baseSuite(), 0, 10, 0); !errors.Is(err, ErrPolicyViolation) {
			t.Fatalf("expected ErrPolicyViolation for attempts override=10, got %v", err)
		}
	})

	t.Run("timeout limit enforced", func(t *testing.T) {
		if err := pol.EnforceSuite(baseSuite(), 0, 0, 300); !errors.Is(err, ErrPolicyViolation) {
			t.Fatalf("expected ErrPolicyViolation for timeout override=300, got %v", err)
		}
	})

	t.Run("remote network egress blocked", func(t *testing.T) {
		s := baseSuite()
		s.Candidates = []suite.Candidate{
			{ID: "remote", Provider: "openai-compat", Endpoint: "https://api.example.com", Model: "gpt-4o"},
		}
		p := DefaultPolicy()
		p.AllowedModelPrefixes = []string{"openai-compat/"}
		if err := p.EnforceSuite(s, 0, 0, 0); !errors.Is(err, ErrPolicyViolation) {
			t.Fatalf("expected ErrPolicyViolation for remote endpoint with allow_network_egress=false, got %v", err)
		}
	})

	t.Run("model prefix spoofing via openai-compat blocked", func(t *testing.T) {
		s := baseSuite()
		s.Candidates = []suite.Candidate{
			{ID: "spoof", Provider: "openai-compat", Endpoint: "http://127.0.0.1:8080", Model: "ollama/gemma3:12b"},
		}
		if err := pol.EnforceSuite(s, 0, 0, 0); !errors.Is(err, ErrPolicyViolation) {
			t.Fatalf("expected ErrPolicyViolation for spoofed openai-compat model prefix, got %v", err)
		}
	})

	t.Run("empty allowed_model_prefixes fails closed", func(t *testing.T) {
		p := DefaultPolicy()
		p.AllowedModelPrefixes = []string{}
		if err := p.EnforceSuite(baseSuite(), 0, 0, 0); !errors.Is(err, ErrPolicyViolation) {
			t.Fatalf("expected ErrPolicyViolation for empty allowed_model_prefixes, got %v", err)
		}
	})

	t.Run("require_sandbox rejects non-sandbox", func(t *testing.T) {
		s := baseSuite()
		s.Sandbox = "none"
		if err := pol.EnforceSuite(s, 0, 0, 0); !errors.Is(err, ErrPolicyViolation) {
			t.Fatalf("expected ErrPolicyViolation for sandbox=none, got %v", err)
		}
	})

	t.Run("candidate workers exceeding policy max_parallel_workers blocked", func(t *testing.T) {
		s := baseSuite()
		s.Workers = 1
		s.Candidates[0].Workers = 4
		if err := pol.EnforceSuite(s, 1, 0, 0); !errors.Is(err, ErrPolicyViolation) {
			t.Fatalf("expected ErrPolicyViolation for candidate workers=4 with policy max=2, got %v", err)
		}
	})

	t.Run("candidate workers within policy max_parallel_workers allowed", func(t *testing.T) {
		s := baseSuite()
		s.Workers = 1
		s.Candidates[0].Workers = 2
		if err := pol.EnforceSuite(s, 1, 0, 0); err != nil {
			t.Fatalf("expected candidate workers=2 with policy max=2 to pass, got %v", err)
		}
	})
}

func TestValidate_PayloadTooLargeDoS(t *testing.T) {
	oversized := strings.Repeat("a", MaxRequestBytes+128)
	resp := ValidateReader(strings.NewReader(oversized))
	if resp.Valid || len(resp.Errors) == 0 || resp.Errors[0].Code != "PAYLOAD_TOO_LARGE" {
		t.Fatalf("expected PAYLOAD_TOO_LARGE, got %+v", resp)
	}
}

func TestValidate_ConcurrentStressN16(t *testing.T) {
	payload := `{"protocol_version":"1.0","tool":"ardent","policy":{"require_sandbox":true,"max_parallel_workers":2}}`
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				resp := ValidateReader(strings.NewReader(payload))
				if !resp.Valid {
					t.Errorf("concurrent validation failed: %+v", resp)
				}
			}
		}()
	}
	wg.Wait()
}

func FuzzValidateBytes(f *testing.F) {
	f.Add([]byte(`{"protocol_version":"1.0","tool":"ardent","policy":{"require_sandbox":true}}`))
	f.Add([]byte(`{"protocol_version":"1.0","tool":"ardent","policy":{"require_sandbox":true,"max_parallel_workers":2}}{}`))
	f.Add([]byte(`{"protocol_version":"2.0","tool":"evil","policy":null}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		resp := ValidateBytes(data)
		if resp.ProtocolVersion != ProtocolVersion || resp.Tool != ToolName {
			t.Fatalf("unexpected envelope header: %+v", resp)
		}
		if resp.Valid && len(resp.Errors) > 0 {
			t.Fatalf("valid response must not contain errors: %+v", resp)
		}
	})
}

func TestEPVP_KitHardenedInvariants(t *testing.T) {
	// Unknown keys must report Field="<unknown>" without echoing the raw key name.
	secretKey := "SECRET_POLICY_KEY_9981"
	resp := ValidateReader(strings.NewReader(`{"protocol_version":"1.0","tool":"ardent","policy":{"require_sandbox":true,"` + secretKey + `":true}}`))
	if resp.Valid || len(resp.Errors) == 0 {
		t.Fatalf("expected invalid response for unknown key, got %+v", resp)
	}
	if resp.Errors[0].Field != "<unknown>" || strings.Contains(resp.Errors[0].Message, secretKey) {
		t.Fatalf("unknown key not redacted properly: %+v", resp.Errors[0])
	}

	// Unicode Cf format characters in string values must be rejected.
	resp = ValidateReader(strings.NewReader(`{"protocol_version":"1.0","tool":"ardent","policy":{"require_sandbox":true,"allowed_model_prefixes":["ollama/\u200b"]}}`))
	if resp.Valid {
		t.Fatalf("expected Unicode Cf character to be rejected")
	}

	// Case-folded duplicate keys must be rejected.
	resp = ValidateReader(strings.NewReader(`{"protocol_version":"1.0","tool":"ardent","policy":{"require_sandbox":true,"REQUIRE_SANDBOX":false}}`))
	if resp.Valid {
		t.Fatalf("expected case-folded duplicate key to be rejected")
	}
}

func TestValidate_OversizedWhitespacePayloadTooLarge(t *testing.T) {
	oversized := strings.Repeat(" ", MaxRequestBytes+16)
	resp := ValidateReader(strings.NewReader(oversized))
	if resp.Valid || len(resp.Errors) == 0 || resp.Errors[0].Code != "PAYLOAD_TOO_LARGE" {
		t.Fatalf("expected PAYLOAD_TOO_LARGE for oversized whitespace, got %+v", resp)
	}
}
