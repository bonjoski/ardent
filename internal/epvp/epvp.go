// Package epvp implements PPMS v1 policy manifest emission, schema-driven
// fail-closed EPVP 1.0 policy validation, and BONJOSKI_POLICY_ARDENT
// startup and runtime enforcement for Ardent.
package epvp

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
	"sync"

	"github.com/bonjoski/ardent/internal/suite"
	kitepvp "github.com/bonjoski/kit/epvp"
)

const (
	// ProtocolVersion is the supported EPVP wire protocol version.
	ProtocolVersion = kitepvp.ProtocolVersion
	// ToolName is the canonical Ardent tool identifier.
	ToolName = "ardent"
	// PolicyEnvVar is the ambient environment variable carrying the effective policy JSON.
	PolicyEnvVar = "BONJOSKI_POLICY_ARDENT"
	// MaxEnvPolicyBytes caps BONJOSKI_POLICY_ARDENT at 64 KiB.
	MaxEnvPolicyBytes = kitepvp.MaxEnvPolicyBytes
	// MaxRequestBytes caps incoming EPVP stdin envelopes at 64 KiB (RFC-2026-12-19-101 §4.2).
	MaxRequestBytes = kitepvp.MaxRequestBytes
	// MaxArrayItems caps array lengths to prevent resource exhaustion.
	MaxArrayItems = kitepvp.MaxArrayItems
	// MaxStringLen caps individual string values to prevent resource exhaustion.
	MaxStringLen = kitepvp.MaxStringLen
)

var (
	// ErrPolicyInvalid is returned when BONJOSKI_POLICY_ARDENT fails fail-closed validation.
	ErrPolicyInvalid = errors.New("epvp: invalid BONJOSKI_POLICY_ARDENT policy")
	// ErrPolicyViolation is returned when an eval suite or CLI override violates active policy.
	ErrPolicyViolation = errors.New("epvp: suite violates active BONJOSKI_POLICY_ARDENT policy")
)

//go:embed policy.manifest.json
var embeddedManifest []byte

// Request is the EPVP 1.0 validation request envelope.
type Request = kitepvp.Request

// ValidationError describes a single fail-closed policy violation without echoing raw policy values.
type ValidationError = kitepvp.ValidationError

// Response is the EPVP 1.0 validation response envelope.
type Response = kitepvp.Response

// Policy represents the effective runtime policy for Ardent.
type Policy struct {
	RequireSandbox       bool     `json:"require_sandbox"`
	MaxParallelWorkers   int      `json:"max_parallel_workers"`
	MaxAttemptsPerCase   int      `json:"max_attempts_per_case"`
	CaseTimeoutSeconds   int      `json:"case_timeout_seconds"`
	AllowNetworkEgress   bool     `json:"allow_network_egress"`
	AllowedModelPrefixes []string `json:"allowed_model_prefixes"`
}

// DefaultPolicy returns Ardent's fail-closed PPMS v1 baseline policy.
func DefaultPolicy() Policy {
	return Policy{
		RequireSandbox:       true,
		MaxParallelWorkers:   2,
		MaxAttemptsPerCase:   5,
		CaseTimeoutSeconds:   120,
		AllowNetworkEgress:   false,
		AllowedModelPrefixes: []string{"ollama/", "mlx/"},
	}
}

var (
	validatorOnce sync.Once
	validatorInst *kitepvp.Validator
)

func getValidator() *kitepvp.Validator {
	validatorOnce.Do(func() {
		v, err := kitepvp.NewValidator(ToolName, embeddedManifest)
		if err != nil {
			panic("epvp: corrupt embedded policy.manifest.json: " + err.Error())
		}
		validatorInst = v
	})
	return validatorInst
}

// ManifestBytes returns a copy of Ardent's embedded canonical PPMS v1 manifest.
func ManifestBytes() []byte {
	return getValidator().ManifestBytes()
}

// LoadFromEnv reads and strictly validates BONJOSKI_POLICY_ARDENT if set.
// When unset, it returns (DefaultPolicy(), false, nil) to preserve zero-config UX.
// When set, malformed, oversized (>64 KiB), or schema-invalid payloads fail closed.
func LoadFromEnv() (Policy, bool, error) {
	pol := DefaultPolicy()
	active, err := getValidator().LoadEnvInto(&pol)
	if err != nil {
		return Policy{}, active, wrapPolicyInvalid(err)
	}
	return pol, active, nil
}

// LoadFromEnvValue validates a candidate policy environment value.
func LoadFromEnvValue(raw string, isSet bool) (Policy, bool, error) {
	pol := DefaultPolicy()
	active, err := getValidator().LoadEnvValueInto(raw, isSet, &pol)
	if err != nil {
		return Policy{}, active, wrapPolicyInvalid(err)
	}
	return pol, active, nil
}

func wrapPolicyInvalid(err error) error {
	if pe, ok := errors.AsType[*kitepvp.PolicyError](err); ok {
		return fmt.Errorf("%w: field %s (%s): %s", ErrPolicyInvalid, pe.Field, pe.Code, pe.Message)
	}
	return fmt.Errorf("%w: %s", ErrPolicyInvalid, err.Error())
}

// EnforceSuite verifies that a validated eval suite and CLI overrides comply with
// the active PPMS v1 policy fail-closed.
func (p Policy) EnforceSuite(s *suite.Suite, workersOverride, attemptsOverride, timeoutOverride int) error {
	if s == nil {
		return fmt.Errorf("%w: nil suite", ErrPolicyViolation)
	}
	if p.RequireSandbox && s.Sandbox != "aegisbox" && s.Sandbox != "airlock" {
		return fmt.Errorf("%w: sandbox %q rejected by require_sandbox=true", ErrPolicyViolation, s.Sandbox)
	}

	workers := s.Workers
	if workersOverride > 0 {
		workers = workersOverride
	}
	if workers > p.MaxParallelWorkers {
		return fmt.Errorf("%w: workers=%d exceeds policy max_parallel_workers=%d", ErrPolicyViolation, workers, p.MaxParallelWorkers)
	}

	attempts := s.Attempts
	if attemptsOverride > 0 {
		attempts = attemptsOverride
	}
	if attempts > p.MaxAttemptsPerCase {
		return fmt.Errorf("%w: attempts=%d exceeds policy max_attempts_per_case=%d", ErrPolicyViolation, attempts, p.MaxAttemptsPerCase)
	}

	timeoutSec := s.TimeoutSec
	if timeoutOverride > 0 {
		timeoutSec = timeoutOverride
	}
	if timeoutSec > p.CaseTimeoutSeconds {
		return fmt.Errorf("%w: timeout_sec=%d exceeds policy case_timeout_seconds=%d", ErrPolicyViolation, timeoutSec, p.CaseTimeoutSeconds)
	}

	for _, c := range s.Candidates {
		if c.Workers > p.MaxParallelWorkers {
			return fmt.Errorf("%w: candidate %q workers=%d exceeds policy max_parallel_workers=%d", ErrPolicyViolation, c.ID, c.Workers, p.MaxParallelWorkers)
		}
		if !p.AllowNetworkEgress && c.Provider == "openai-compat" {
			u, err := url.Parse(c.Endpoint)
			if err != nil || !suite.IsExplicitLoopbackHost(u.Hostname()) {
				return fmt.Errorf("%w: candidate %q remote endpoint blocked by allow_network_egress=false", ErrPolicyViolation, c.ID)
			}
		}
		if !p.AllowsCandidate(c) {
			return fmt.Errorf("%w: candidate %q model blocked by allowed_model_prefixes", ErrPolicyViolation, c.ID)
		}
	}
	return nil
}

// AllowsCandidate reports whether candidate c matches at least one prefix in AllowedModelPrefixes.
// Provider-qualified canonicalization prevents provider=openai-compat / model=ollama/foo spoofing.
func (p Policy) AllowsCandidate(c suite.Candidate) bool {
	if len(p.AllowedModelPrefixes) == 0 {
		return false
	}
	var canonical string
	if c.Provider == "agent" {
		bin := ""
		if len(c.AgentCmd) > 0 {
			bin = strings.TrimSpace(c.AgentCmd[0])
		}
		canonical = "agent/" + bin
	} else {
		m := strings.TrimSpace(c.Model)
		m = strings.TrimPrefix(m, c.Provider+"/")
		canonical = c.Provider + "/" + m
	}
	for _, pref := range p.AllowedModelPrefixes {
		if pref == "" {
			continue
		}
		if strings.HasPrefix(canonical, pref) {
			return true
		}
	}
	return false
}

// ValidateReader reads an EPVP 1.0 JSON request from r and validates the Ardent policy block.
func ValidateReader(r io.Reader) Response {
	if r == nil {
		return Response{ProtocolVersion: ProtocolVersion, Tool: ToolName, Errors: []ValidationError{{Field: "$", Code: "EMPTY_INPUT", Message: "validation input stream is nil"}}}
	}
	raw, err := io.ReadAll(io.LimitReader(r, MaxRequestBytes+1))
	if err != nil {
		return Response{ProtocolVersion: ProtocolVersion, Tool: ToolName, Errors: []ValidationError{{Field: "$", Code: "READ_ERROR", Message: "failed to read validation request"}}}
	}
	if len(raw) > MaxRequestBytes {
		return Response{ProtocolVersion: ProtocolVersion, Tool: ToolName, Errors: []ValidationError{{Field: "$", Code: "PAYLOAD_TOO_LARGE", Message: fmt.Sprintf("validation payload exceeds %d byte cap", MaxRequestBytes)}}}
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return Response{ProtocolVersion: ProtocolVersion, Tool: ToolName, Errors: []ValidationError{{Field: "$", Code: "EMPTY_INPUT", Message: "empty validation payload"}}}
	}
	return ValidateBytes(raw)
}

// ValidateBytes validates a raw JSON EPVP 1.0 request payload.
func ValidateBytes(raw []byte) Response {
	resp := getValidator().ValidateBytes(raw)
	if !hasStructuralError(resp.Errors) {
		var req Request
		if err := json.Unmarshal(raw, &req); err == nil && len(req.Policy) > 0 && strings.TrimSpace(string(req.Policy)) != "null" {
			resp.Warnings = appendDomainWarnings(resp.Warnings, req.Policy, resp.Errors)
		}
	}
	return resp
}

// ValidatePolicyBlock strictly validates a raw policy JSON object against the embedded PPMS v1 schema.
func ValidatePolicyBlock(rawPolicy []byte) ([]ValidationError, []string) {
	errs, warnings := getValidator().ValidatePolicyBlock(rawPolicy)
	if !hasStructuralError(errs) {
		warnings = appendDomainWarnings(warnings, rawPolicy, errs)
	}
	return errs, warnings
}

func hasStructuralError(errs []ValidationError) bool {
	for _, e := range errs {
		switch e.Code {
		case "MALFORMED_JSON", "TRAILING_DATA", "PAYLOAD_TOO_LARGE", "EMPTY_INPUT", "READ_ERROR":
			return true
		}
	}
	return false
}

func appendDomainWarnings(warnings []string, rawPolicy []byte, errs []ValidationError) []string {
	var obj map[string]any
	if err := json.Unmarshal(rawPolicy, &obj); err != nil {
		return warnings
	}
	errFields := make(map[string]struct{}, len(errs))
	for _, e := range errs {
		errFields[e.Field] = struct{}{}
	}
	if _, bad := errFields["require_sandbox"]; !bad {
		if b, ok := obj["require_sandbox"].(bool); ok && !b {
			warnings = append(warnings, "require_sandbox=false weakens sandbox isolation requirement")
		}
	}
	if _, bad := errFields["allow_network_egress"]; !bad {
		if b, ok := obj["allow_network_egress"].(bool); ok && b {
			warnings = append(warnings, "allow_network_egress=true permits remote non-loopback model provider calls")
		}
	}
	return warnings
}
