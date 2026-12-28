package suite

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"

	"go.yaml.in/yaml/v3"
)

const (
	// MaxSuiteFileBytes bounds eval.yaml size to prevent DoS during parsing.
	MaxSuiteFileBytes int64 = 1 * 1024 * 1024
	// MaxPromptFileBytes bounds external prompt files loaded via os.OpenRoot.
	MaxPromptFileBytes int64 = 256 * 1024
	// DefaultTimeoutSec is the per-trial wall-clock timeout.
	DefaultTimeoutSec = 120
	// MaxTimeoutSec caps per-trial timeout.
	MaxTimeoutSec = 3600
	// DefaultWorkers is the default bounded microVM worker concurrency.
	DefaultWorkers = 2
	// MaxWorkers is the hard ceiling for concurrent sandboxes.
	MaxWorkers = 4
	// DefaultMaxDiffLines bounds patch size per trial.
	DefaultMaxDiffLines = 500
	// MaxAllowedDiffLines is the upper limit for max_diff_lines.
	MaxAllowedDiffLines = 10000
	// MaxAttempts caps pass@k attempts per (task, candidate).
	MaxAttempts = 50
	// MaxCandidateTokens caps per-candidate max_tokens / num_predict.
	MaxCandidateTokens = 32768
	// MaxJSONAssertions caps deterministic json_assertions entries per task.
	MaxJSONAssertions = 32
	// MaxJSONAssertionRegexBytes caps each json_assertions regex pattern (Go RE2).
	MaxJSONAssertionRegexBytes = 256
	// MaxJSONAssertionInItems caps enum members inside an assertion `in` list.
	MaxJSONAssertionInItems = 64
	// MaxJSONAssertionTextBytes caps contains/not_contains needle and individual assertion string/key bytes.
	MaxJSONAssertionTextBytes = 4096
	// MaxJSONAssertionValueDepth caps recursive nesting inside equals/in values.
	MaxJSONAssertionValueDepth = 16
	// MaxJSONAssertionValueNodes caps total nested elements inside equals/in values.
	MaxJSONAssertionValueNodes = 256
	// MaxJSONAssertionValueBytes caps aggregate string/key bytes inside equals/in values (mitigates YAML alias amplification).
	MaxJSONAssertionValueBytes = 16 * 1024

	DefaultOllamaEndpoint = "http://127.0.0.1:11434"
	DefaultMLXEndpoint    = "http://127.0.0.1:8080"
)

var (
	idRe                = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)
	suiteNameRe         = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$`)
	gitRefRe            = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._/^~-]{0,127}$`)
	locksmithKeyRe      = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)
	bareBinRe           = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)
	keepAliveRe         = regexp.MustCompile(`^(?:0|-1|[0-9]{1,5}(?:s|m|h))$`)
	jsonAssertionPathRe = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,128}$`)

	// AllowedGraderBinaries is a strict default-deny allowlist of canonical test/lint runners.
	// Shell interpreters (sh, bash, zsh, env, etc.) and arbitrary command runners (make, bare node) are forbidden.
	AllowedGraderBinaries = map[string]bool{
		"go":            true,
		"pytest":        true,
		"python3":       true,
		"cargo":         true,
		"npm":           true,
		"pnpm":          true,
		"yarn":          true,
		"ruff":          true,
		"golangci-lint": true,
		"ctest":         true,
		"swift":         true,
		"zig":           true,
		"dotnet":        true,
		"jest":          true,
		"vitest":        true,
		"tsc":           true,
		"true":          true,
		"false":         true,
	}

	// AllowedAgentBinaries restricts sandboxed agent mode to known coding agent CLIs.
	AllowedAgentBinaries = map[string]bool{
		"agi":    true,
		"agy":    true,
		"claude": true,
		"codex":  true,
		"cursor": true,
		"aider":  true,
	}

	restrictedRemotePrefixes = mustParsePrefixes([]string{
		"0.0.0.0/8",
		"10.0.0.0/8",
		"100.64.0.0/10",
		"127.0.0.0/8",
		"169.254.0.0/16",
		"172.16.0.0/12",
		"192.0.0.0/24",
		"192.0.2.0/24",
		"192.168.0.0/16",
		"198.18.0.0/15",
		"198.51.100.0/24",
		"203.0.113.0/24",
		"224.0.0.0/4",
		"240.0.0.0/4",
		"::/128",
		"::1/128",
		"64:ff9b::/96",
		"64:ff9b:1::/48",
		"100::/64",
		"2001:db8::/32",
		"fc00::/7",
		"fe80::/10",
		"ff00::/8",
	})

	ErrValidation = errors.New("eval suite validation failed")
)

func mustParsePrefixes(raw []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(raw))
	for _, s := range raw {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

// IsRestrictedRemoteIP returns true if ip belongs to loopback, private, link-local,
// CGNAT (100.64.0.0/10), NAT64 (64:ff9b::/96), benchmarking, documentation, multicast, or unspecified ranges.
func IsRestrictedRemoteIP(ip netip.Addr) bool {
	u := ip.Unmap()
	if !u.IsValid() || u.Zone() != "" || !u.IsGlobalUnicast() || u.IsLoopback() || u.IsPrivate() ||
		u.IsLinkLocalUnicast() || u.IsLinkLocalMulticast() || u.IsUnspecified() || u.IsMulticast() {
		return true
	}
	for _, p := range restrictedRemotePrefixes {
		if p.Contains(u) {
			return true
		}
	}
	return false
}

// IsExplicitLoopbackHost reports whether host is literally localhost, 127.0.0.1/8, or ::1.
func IsExplicitLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "localhost" {
		return true
	}
	if ip, err := netip.ParseAddr(h); err == nil {
		return ip.Unmap().IsLoopback()
	}
	return false
}

// Suite is the top-level declarative eval.yaml specification.
type Suite struct {
	Version    int         `yaml:"version" json:"version"`
	Name       string      `yaml:"name" json:"name"`
	Repo       string      `yaml:"repo" json:"repo"`
	BaseRef    string      `yaml:"base_ref" json:"base_ref"`
	Sandbox    string      `yaml:"sandbox" json:"sandbox"`
	TimeoutSec int         `yaml:"timeout_sec" json:"timeout_sec"`
	Workers    int         `yaml:"workers" json:"workers"`
	Attempts   int         `yaml:"attempts" json:"attempts"`
	Candidates []Candidate `yaml:"candidates" json:"candidates"`
	Tasks      []Task      `yaml:"tasks" json:"tasks"`

	// BaseDir is populated by LoadFile and used to resolve prompt_file via os.OpenRoot.
	BaseDir string `yaml:"-" json:"-"`
}

// Candidate defines a model + prompt variant (or sandboxed agent CLI) under evaluation.
type Candidate struct {
	ID           string   `yaml:"id" json:"id"`
	Provider     string   `yaml:"provider" json:"provider"`
	Model        string   `yaml:"model" json:"model"`
	Endpoint     string   `yaml:"endpoint,omitempty" json:"endpoint,omitempty"`
	PromptFile   string   `yaml:"prompt_file,omitempty" json:"prompt_file,omitempty"`
	SystemPrompt string   `yaml:"system_prompt,omitempty" json:"system_prompt,omitempty"`
	LocksmithKey string   `yaml:"locksmith_key,omitempty" json:"locksmith_key,omitempty"`
	AgentCmd     []string `yaml:"agent_cmd,omitempty" json:"agent_cmd,omitempty"`
	Temperature  *float64 `yaml:"temperature,omitempty" json:"temperature,omitempty"`
	Workers      int      `yaml:"workers,omitempty" json:"workers,omitempty"`
	MaxTokens    int      `yaml:"max_tokens,omitempty" json:"max_tokens,omitempty"`
	Think        *bool    `yaml:"think,omitempty" json:"think,omitempty"`
	Format       string   `yaml:"format,omitempty" json:"format,omitempty"`
	KeepAlive    string   `yaml:"keep_alive,omitempty" json:"keep_alive,omitempty"`

	// ResolvedSystemPrompt holds the merged inline + prompt_file content after Load/Validate.
	ResolvedSystemPrompt string `yaml:"-" json:"-"`
}

// Task defines one deterministic coding or structured-output benchmark task.
type Task struct {
	ID           string       `yaml:"id" json:"id"`
	Prompt       string       `yaml:"prompt" json:"prompt"`
	ContextFiles []string     `yaml:"context_files,omitempty" json:"context_files,omitempty"`
	Grader       GraderConfig `yaml:"grader" json:"grader"`
}

// GraderConfig defines how candidate outputs are deterministically graded.
type GraderConfig struct {
	Type             string          `yaml:"type" json:"type"`
	AllowlistedCmd   []string        `yaml:"allowlisted_cmd,omitempty" json:"allowlisted_cmd,omitempty"`
	MaxDiffLines     int             `yaml:"max_diff_lines,omitempty" json:"max_diff_lines,omitempty"`
	AllowTestEdits   bool            `yaml:"allow_test_edits,omitempty" json:"allow_test_edits,omitempty"`
	AllowedPaths     []string        `yaml:"allowed_paths,omitempty" json:"allowed_paths,omitempty"`
	RequiredJSONKeys []string        `yaml:"required_json_keys,omitempty" json:"required_json_keys,omitempty"`
	JSONAssertions   []JSONAssertion `yaml:"json_assertions,omitempty" json:"json_assertions,omitempty"`
}

// JSONAssertion defines one deterministic semantic assertion over decoded JSON output.
// Equals intentionally omits json omitempty so false, 0, and "" stay distinct in trial_cache keys.
type JSONAssertion struct {
	Path            string `yaml:"path" json:"path"`
	Type            string `yaml:"type,omitempty" json:"type,omitempty"`
	Equals          any    `yaml:"equals,omitempty" json:"equals"`
	In              []any  `yaml:"in,omitempty" json:"in,omitempty"`
	Contains        string `yaml:"contains,omitempty" json:"contains,omitempty"`
	NotContains     string `yaml:"not_contains,omitempty" json:"not_contains,omitempty"`
	Regex           string `yaml:"regex,omitempty" json:"regex,omitempty"`
	MinLen          *int   `yaml:"min_len,omitempty" json:"min_len,omitempty"`
	MaxLen          *int   `yaml:"max_len,omitempty" json:"max_len,omitempty"`
	CaseInsensitive bool   `yaml:"case_insensitive,omitempty" json:"case_insensitive,omitempty"`
}

// LoadFile reads, parses (strict known fields), and validates an eval.yaml file.
func LoadFile(path string) (*Suite, error) {
	if strings.TrimSpace(path) == "" || strings.ContainsRune(path, '\x00') {
		return nil, fmt.Errorf("%w: invalid suite path", ErrValidation)
	}
	absPath, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("%w: resolve path: %v", ErrValidation, err)
	}
	fi, err := os.Lstat(absPath)
	if err != nil {
		return nil, fmt.Errorf("%w: stat suite file: %v", ErrValidation, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: suite file %q must not be a symlink", ErrValidation, path)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: suite file %q must be a regular file", ErrValidation, path)
	}

	f, err := os.Open(absPath)
	if err != nil {
		return nil, fmt.Errorf("%w: open suite file: %v", ErrValidation, err)
	}
	defer f.Close()

	raw, err := io.ReadAll(io.LimitReader(f, MaxSuiteFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: read suite file: %v", ErrValidation, err)
	}
	if int64(len(raw)) > MaxSuiteFileBytes {
		return nil, fmt.Errorf("%w: suite file exceeds %d byte cap", ErrValidation, MaxSuiteFileBytes)
	}

	return Parse(raw, filepath.Dir(absPath))
}

// Parse decodes YAML bytes with strict KnownFields(true) and validates the Suite.
func Parse(raw []byte, baseDir string) (*Suite, error) {
	var s Suite
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&s); err != nil {
		return nil, fmt.Errorf("%w: yaml parse error: %v", ErrValidation, err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("%w: multi-document YAML is not permitted", ErrValidation)
	}

	s.BaseDir = baseDir
	if err := s.NormalizeAndValidate(); err != nil {
		return nil, err
	}
	return &s, nil
}

// NormalizeAndValidate applies defaults and enforces all fail-closed schema invariants.
func (s *Suite) NormalizeAndValidate() error {
	if s.Version != 1 {
		return fmt.Errorf("%w: unsupported version %d (must be 1)", ErrValidation, s.Version)
	}
	if !suiteNameRe.MatchString(s.Name) {
		return fmt.Errorf("%w: invalid suite name %q", ErrValidation, s.Name)
	}
	if err := s.validateRepoAndSandbox(); err != nil {
		return err
	}
	if err := s.validateCandidates(); err != nil {
		return err
	}
	return s.validateTasks()
}

func (s *Suite) validateRepoAndSandbox() error {
	if strings.TrimSpace(s.Repo) == "" || strings.ContainsRune(s.Repo, '\x00') {
		return fmt.Errorf("%w: repo path is required", ErrValidation)
	}
	if !filepath.IsAbs(s.Repo) && s.BaseDir != "" {
		s.Repo = filepath.Clean(filepath.Join(s.BaseDir, s.Repo))
	} else {
		s.Repo = filepath.Clean(s.Repo)
	}

	if strings.TrimSpace(s.BaseRef) == "" {
		s.BaseRef = "HEAD"
	}
	if err := ValidateGitRef(s.BaseRef); err != nil {
		return err
	}

	if strings.TrimSpace(s.Sandbox) == "" {
		s.Sandbox = "aegisbox"
	}
	switch s.Sandbox {
	case "aegisbox", "airlock":
	default:
		return fmt.Errorf("%w: unsupported sandbox %q (allowed: aegisbox, airlock)", ErrValidation, s.Sandbox)
	}

	if s.TimeoutSec == 0 {
		s.TimeoutSec = DefaultTimeoutSec
	}
	if s.TimeoutSec < 1 || s.TimeoutSec > MaxTimeoutSec {
		return fmt.Errorf("%w: timeout_sec=%d out of range [1..%d]", ErrValidation, s.TimeoutSec, MaxTimeoutSec)
	}

	if s.Workers == 0 {
		s.Workers = DefaultWorkers
	}
	if s.Workers < 1 || s.Workers > MaxWorkers {
		return fmt.Errorf("%w: workers=%d out of range [1..%d]", ErrValidation, s.Workers, MaxWorkers)
	}

	if s.Attempts == 0 {
		s.Attempts = 1
	}
	if s.Attempts < 1 || s.Attempts > MaxAttempts {
		return fmt.Errorf("%w: attempts=%d out of range [1..%d]", ErrValidation, s.Attempts, MaxAttempts)
	}
	return nil
}

func (s *Suite) validateCandidates() error {
	if len(s.Candidates) == 0 {
		return fmt.Errorf("%w: at least one candidate is required", ErrValidation)
	}
	seen := make(map[string]bool, len(s.Candidates))
	for i := range s.Candidates {
		c := &s.Candidates[i]
		if !idRe.MatchString(c.ID) {
			return fmt.Errorf("%w: invalid candidate id %q", ErrValidation, c.ID)
		}
		if seen[c.ID] {
			return fmt.Errorf("%w: duplicate candidate id %q", ErrValidation, c.ID)
		}
		seen[c.ID] = true

		if err := validateCandidateProvider(c); err != nil {
			return err
		}
		if c.Temperature != nil && (*c.Temperature < 0 || *c.Temperature > 2) {
			return fmt.Errorf("%w: candidate %q temperature must be in [0, 2]", ErrValidation, c.ID)
		}
		if c.Workers != 0 && (c.Workers < 1 || c.Workers > MaxWorkers) {
			return fmt.Errorf("%w: candidate %q workers=%d out of range [1..%d]", ErrValidation, c.ID, c.Workers, MaxWorkers)
		}
		if c.MaxTokens != 0 && (c.MaxTokens < 1 || c.MaxTokens > MaxCandidateTokens) {
			return fmt.Errorf("%w: candidate %q max_tokens=%d out of range [1..%d]", ErrValidation, c.ID, c.MaxTokens, MaxCandidateTokens)
		}
		switch c.Format {
		case "", "json", "none":
		default:
			return fmt.Errorf("%w: candidate %q unsupported format %q (allowed: json, none)", ErrValidation, c.ID, c.Format)
		}
		if c.KeepAlive != "" && !keepAliveRe.MatchString(c.KeepAlive) {
			return fmt.Errorf("%w: candidate %q invalid keep_alive %q", ErrValidation, c.ID, c.KeepAlive)
		}
		if err := resolveCandidatePrompt(c, s.BaseDir); err != nil {
			return err
		}
	}
	return nil
}

func validateCandidateProvider(c *Candidate) error {
	switch c.Provider {
	case "ollama":
		if strings.TrimSpace(c.Endpoint) == "" {
			c.Endpoint = DefaultOllamaEndpoint
		}
		if err := ValidateLocalEndpoint(c.Endpoint); err != nil {
			return fmt.Errorf("%w: candidate %q: %v", ErrValidation, c.ID, err)
		}
		if err := validateModelName(c.ID, c.Model); err != nil {
			return err
		}
		if c.LocksmithKey != "" {
			return fmt.Errorf("%w: candidate %q: local ollama provider must not specify locksmith_key", ErrValidation, c.ID)
		}
	case "mlx":
		if strings.TrimSpace(c.Endpoint) == "" {
			c.Endpoint = DefaultMLXEndpoint
		}
		if err := ValidateLocalEndpoint(c.Endpoint); err != nil {
			return fmt.Errorf("%w: candidate %q: %v", ErrValidation, c.ID, err)
		}
		if err := validateModelName(c.ID, c.Model); err != nil {
			return err
		}
		if c.LocksmithKey != "" {
			return fmt.Errorf("%w: candidate %q: local mlx provider must not specify locksmith_key", ErrValidation, c.ID)
		}
	case "openai-compat":
		if strings.TrimSpace(c.Endpoint) == "" {
			return fmt.Errorf("%w: candidate %q: openai-compat requires an explicit endpoint", ErrValidation, c.ID)
		}
		if err := ValidateRemoteOrLoopbackEndpoint(c.Endpoint); err != nil {
			return fmt.Errorf("%w: candidate %q: %v", ErrValidation, c.ID, err)
		}
		if err := validateModelName(c.ID, c.Model); err != nil {
			return err
		}
		if c.LocksmithKey != "" && !ValidateLocksmithKey(c.LocksmithKey) {
			return fmt.Errorf("%w: candidate %q: invalid locksmith_key %q", ErrValidation, c.ID, c.LocksmithKey)
		}
	case "agent":
		if err := ValidateAgentCommand(c.AgentCmd); err != nil {
			return fmt.Errorf("%w: candidate %q: %v", ErrValidation, c.ID, err)
		}
		if c.LocksmithKey != "" && !ValidateLocksmithKey(c.LocksmithKey) {
			return fmt.Errorf("%w: candidate %q: invalid locksmith_key %q", ErrValidation, c.ID, c.LocksmithKey)
		}
	default:
		return fmt.Errorf("%w: candidate %q unsupported provider %q (allowed: ollama, mlx, openai-compat, agent)", ErrValidation, c.ID, c.Provider)
	}
	return nil
}

// ValidateLocksmithKey rejects leading hyphens and non-identifier characters.
func ValidateLocksmithKey(k string) bool {
	return locksmithKeyRe.MatchString(k)
}

func validateModelName(candID, model string) error {
	m := strings.TrimSpace(model)
	if m == "" || len(m) > 256 || hasControlChars(m) {
		return fmt.Errorf("%w: candidate %q invalid model %q", ErrValidation, candID, model)
	}
	return nil
}

func resolveCandidatePrompt(c *Candidate, baseDir string) error {
	if int64(len(c.SystemPrompt)) > MaxPromptFileBytes {
		return fmt.Errorf("%w: candidate %q system_prompt exceeds %d bytes", ErrValidation, c.ID, MaxPromptFileBytes)
	}
	parts := []string{}
	if strings.TrimSpace(c.SystemPrompt) != "" {
		parts = append(parts, c.SystemPrompt)
	}
	if strings.TrimSpace(c.PromptFile) != "" {
		if err := ValidateRelativeSafePath(c.PromptFile); err != nil {
			return fmt.Errorf("%w: candidate %q prompt_file: %v", ErrValidation, c.ID, err)
		}
		if baseDir != "" {
			data, err := readConfinedFile(baseDir, c.PromptFile, MaxPromptFileBytes)
			if err != nil {
				return fmt.Errorf("%w: candidate %q prompt_file %q: %v", ErrValidation, c.ID, c.PromptFile, err)
			}
			parts = append(parts, string(data))
		}
	}
	c.ResolvedSystemPrompt = strings.Join(parts, "\n\n")
	return nil
}

func readConfinedFile(baseDir, relPath string, limit int64) ([]byte, error) {
	root, err := os.OpenRoot(baseDir)
	if err != nil {
		return nil, fmt.Errorf("open root %q: %w", baseDir, err)
	}
	defer root.Close()

	fi, err := root.Lstat(relPath)
	if err != nil {
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("symlink refused fail-closed")
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("non-regular file refused")
	}

	f, err := root.Open(relPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("file exceeds %d byte cap", limit)
	}
	return data, nil
}

func (s *Suite) validateTasks() error {
	if len(s.Tasks) == 0 {
		return fmt.Errorf("%w: at least one task is required", ErrValidation)
	}
	seen := make(map[string]bool, len(s.Tasks))
	for i := range s.Tasks {
		t := &s.Tasks[i]
		if !idRe.MatchString(t.ID) {
			return fmt.Errorf("%w: invalid task id %q", ErrValidation, t.ID)
		}
		if seen[t.ID] {
			return fmt.Errorf("%w: duplicate task id %q", ErrValidation, t.ID)
		}
		seen[t.ID] = true

		if strings.TrimSpace(t.Prompt) == "" || len(t.Prompt) > 64*1024 || strings.ContainsRune(t.Prompt, '\x00') {
			return fmt.Errorf("%w: task %q requires non-empty prompt <= 64 KiB", ErrValidation, t.ID)
		}
		for _, cf := range t.ContextFiles {
			if err := ValidateRelativeSafePath(cf); err != nil {
				return fmt.Errorf("%w: task %q context_files %q: %v", ErrValidation, t.ID, cf, err)
			}
			if IsSensitiveRepoPath(cf) {
				return fmt.Errorf("%w: task %q context_files %q references restricted path", ErrValidation, t.ID, cf)
			}
		}
		if err := validateGrader(t.ID, &t.Grader); err != nil {
			return err
		}
	}
	return nil
}

func validateGrader(taskID string, g *GraderConfig) error {
	if strings.TrimSpace(g.Type) == "" {
		g.Type = "command"
	}
	if g.MaxDiffLines == 0 {
		g.MaxDiffLines = DefaultMaxDiffLines
	}
	if g.MaxDiffLines < 1 || g.MaxDiffLines > MaxAllowedDiffLines {
		return fmt.Errorf("%w: task %q max_diff_lines=%d out of range [1..%d]", ErrValidation, taskID, g.MaxDiffLines, MaxAllowedDiffLines)
	}
	for _, ap := range g.AllowedPaths {
		if err := ValidateRelativeSafePath(ap); err != nil {
			return fmt.Errorf("%w: task %q allowed_paths %q: %v", ErrValidation, taskID, ap, err)
		}
	}

	switch g.Type {
	case "command":
		if len(g.JSONAssertions) > 0 {
			return fmt.Errorf("%w: task %q json_assertions is only allowed when grader.type is 'json-schema'", ErrValidation, taskID)
		}
		if err := ValidateGraderCommand(g.AllowlistedCmd); err != nil {
			return fmt.Errorf("%w: task %q grader: %v", ErrValidation, taskID, err)
		}
	case "json-schema":
		if len(g.RequiredJSONKeys) == 0 {
			return fmt.Errorf("%w: task %q json-schema grader requires required_json_keys", ErrValidation, taskID)
		}
		for _, k := range g.RequiredJSONKeys {
			if strings.TrimSpace(k) == "" || hasControlChars(k) {
				return fmt.Errorf("%w: task %q invalid required_json_keys entry %q", ErrValidation, taskID, k)
			}
		}
		if err := ValidateJSONAssertions(g.JSONAssertions); err != nil {
			return fmt.Errorf("%w: task %q %v", ErrValidation, taskID, err)
		}
	default:
		return fmt.Errorf("%w: task %q unsupported grader type %q (allowed: command, json-schema)", ErrValidation, taskID, g.Type)
	}
	return nil
}

// UnmarshalYAML strictly enforces known fields, rejects duplicate keys, and forbids explicit equals: null.
func (a *JSONAssertion) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind != yaml.MappingNode {
		return fmt.Errorf("json_assertions entry must be a mapping")
	}
	allowed := map[string]bool{
		"path":             true,
		"type":             true,
		"equals":           true,
		"in":               true,
		"contains":         true,
		"not_contains":     true,
		"regex":            true,
		"min_len":          true,
		"max_len":          true,
		"case_insensitive": true,
	}
	seen := make(map[string]bool, len(value.Content)/2)
	for i := 0; i+1 < len(value.Content); i += 2 {
		kNode, vNode := value.Content[i], value.Content[i+1]
		if kNode.Kind != yaml.ScalarNode || kNode.Tag != "!!str" {
			return fmt.Errorf("json_assertions key must be a string")
		}
		key := kNode.Value
		if !allowed[key] {
			return fmt.Errorf("field %s not found in type suite.JSONAssertion", key)
		}
		if seen[key] {
			return fmt.Errorf("duplicate json_assertions field %q", key)
		}
		seen[key] = true
		if key == "equals" {
			target := vNode
			for hops := 0; target != nil && target.Kind == yaml.AliasNode && target.Alias != nil && hops < 16; hops++ {
				target = target.Alias
			}
			if target != nil && target.Kind == yaml.AliasNode {
				return fmt.Errorf("json_assertions equals alias chain exceeds 16 hops")
			}
			if target != nil && target.Kind == yaml.ScalarNode && target.Tag == "!!null" {
				return fmt.Errorf("json_assertions equals must not be explicit null")
			}
		}
	}
	type rawJSONAssertion JSONAssertion
	var raw rawJSONAssertion
	if err := value.Decode(&raw); err != nil {
		return err
	}
	*a = JSONAssertion(raw)
	return nil
}

// ValidateJSONAssertionPath validates a dot-separated ASCII JSON assertion path.
func ValidateJSONAssertionPath(p string) error {
	if !jsonAssertionPathRe.MatchString(p) {
		return fmt.Errorf("invalid json_assertions path %q (must match ^[a-zA-Z0-9_.-]{1,128}$)", p)
	}
	if strings.HasPrefix(p, ".") || strings.HasSuffix(p, ".") || strings.Contains(p, "..") {
		return fmt.Errorf("invalid json_assertions path %q (leading/trailing '.' or '..' forbidden)", p)
	}
	return nil
}

// ValidateJSONAssertions enforces fail-closed bounds, ASCII path allowlist, and Go RE2 compilation.
func ValidateJSONAssertions(assertions []JSONAssertion) error {
	if len(assertions) > MaxJSONAssertions {
		return fmt.Errorf("json_assertions count %d exceeds cap %d", len(assertions), MaxJSONAssertions)
	}
	for i, a := range assertions {
		if err := ValidateJSONAssertionPath(a.Path); err != nil {
			return fmt.Errorf("json_assertions[%d]: %v", i, err)
		}
		switch a.Type {
		case "", "string", "number", "boolean", "array", "object":
		default:
			return fmt.Errorf("json_assertions[%d] (%s): unsupported type %q", i, a.Path, a.Type)
		}
		if a.Equals != nil {
			nodes, totalBytes := 0, 0
			if err := validateJSONAssertionValue(a.Equals, 0, &nodes, &totalBytes); err != nil {
				return fmt.Errorf("json_assertions[%d] (%s): invalid equals value: %v", i, a.Path, err)
			}
		}
		if a.In != nil {
			if len(a.In) == 0 {
				return fmt.Errorf("json_assertions[%d] (%s): in list must not be empty", i, a.Path)
			}
			if len(a.In) > MaxJSONAssertionInItems {
				return fmt.Errorf("json_assertions[%d] (%s): in list length %d exceeds cap %d", i, a.Path, len(a.In), MaxJSONAssertionInItems)
			}
			nodes, totalBytes := 0, 0
			for j, item := range a.In {
				if item == nil {
					return fmt.Errorf("json_assertions[%d] (%s): in[%d] must not be null", i, a.Path, j)
				}
				if err := validateJSONAssertionValue(item, 0, &nodes, &totalBytes); err != nil {
					return fmt.Errorf("json_assertions[%d] (%s): invalid in[%d]: %v", i, a.Path, j, err)
				}
			}
		}
		if len(a.Contains) > MaxJSONAssertionTextBytes {
			return fmt.Errorf("json_assertions[%d] (%s): contains exceeds %d byte cap", i, a.Path, MaxJSONAssertionTextBytes)
		}
		if len(a.NotContains) > MaxJSONAssertionTextBytes {
			return fmt.Errorf("json_assertions[%d] (%s): not_contains exceeds %d byte cap", i, a.Path, MaxJSONAssertionTextBytes)
		}
		if a.Regex != "" {
			if len(a.Regex) > MaxJSONAssertionRegexBytes {
				return fmt.Errorf("json_assertions[%d] (%s): regex length %d exceeds %d byte cap", i, a.Path, len(a.Regex), MaxJSONAssertionRegexBytes)
			}
			if _, err := regexp.Compile(a.Regex); err != nil {
				return fmt.Errorf("json_assertions[%d] (%s): invalid regex: %v", i, a.Path, err)
			}
			if a.CaseInsensitive {
				if _, err := regexp.Compile("(?i)" + a.Regex); err != nil {
					return fmt.Errorf("json_assertions[%d] (%s): invalid case-insensitive regex: %v", i, a.Path, err)
				}
			}
		}
		if a.MinLen != nil && *a.MinLen < 0 {
			return fmt.Errorf("json_assertions[%d] (%s): min_len=%d must be >= 0", i, a.Path, *a.MinLen)
		}
		if a.MaxLen != nil && *a.MaxLen < 0 {
			return fmt.Errorf("json_assertions[%d] (%s): max_len=%d must be >= 0", i, a.Path, *a.MaxLen)
		}
		if a.MinLen != nil && a.MaxLen != nil && *a.MinLen > *a.MaxLen {
			return fmt.Errorf("json_assertions[%d] (%s): min_len=%d exceeds max_len=%d", i, a.Path, *a.MinLen, *a.MaxLen)
		}
	}
	return nil
}

func validateJSONAssertionValue(v any, depth int, nodes, totalBytes *int) error {
	if depth > MaxJSONAssertionValueDepth {
		return fmt.Errorf("value nesting exceeds %d", MaxJSONAssertionValueDepth)
	}
	*nodes++
	if *nodes > MaxJSONAssertionValueNodes {
		return fmt.Errorf("value node count exceeds %d", MaxJSONAssertionValueNodes)
	}
	switch x := v.(type) {
	case nil, bool, int, int64, uint64:
		return nil
	case string:
		if len(x) > MaxJSONAssertionTextBytes {
			return fmt.Errorf("string length %d exceeds %d byte cap", len(x), MaxJSONAssertionTextBytes)
		}
		*totalBytes += len(x)
		if *totalBytes > MaxJSONAssertionValueBytes {
			return fmt.Errorf("aggregate assertion value bytes exceed %d byte cap", MaxJSONAssertionValueBytes)
		}
		return nil
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) {
			return errors.New("non-finite float is forbidden")
		}
		return nil
	case []any:
		for _, elem := range x {
			if err := validateJSONAssertionValue(elem, depth+1, nodes, totalBytes); err != nil {
				return err
			}
		}
		return nil
	case map[string]any:
		for k, elem := range x {
			if hasControlChars(k) {
				return fmt.Errorf("object key %q contains control characters", k)
			}
			if len(k) > MaxJSONAssertionTextBytes {
				return fmt.Errorf("object key length %d exceeds %d byte cap", len(k), MaxJSONAssertionTextBytes)
			}
			*totalBytes += len(k)
			if *totalBytes > MaxJSONAssertionValueBytes {
				return fmt.Errorf("aggregate assertion value bytes exceed %d byte cap", MaxJSONAssertionValueBytes)
			}
			if err := validateJSONAssertionValue(elem, depth+1, nodes, totalBytes); err != nil {
				return err
			}
		}
		return nil
	default:
		return fmt.Errorf("unsupported value type %T", v)
	}
}

type flagPolicy struct {
	boolFlags  map[string]bool
	valueFlags map[string]bool
}

var (
	goSubcommandPolicies = map[string]flagPolicy{
		"test": {
			boolFlags: map[string]bool{
				"race": true, "v": true, "short": true, "cover": true, "json": true,
				"failfast": true, "benchmem": true, "x": false,
			},
			valueFlags: map[string]bool{
				"count": true, "run": true, "skip": true, "timeout": true, "tags": true,
				"parallel": true, "mod": true, "bench": true, "benchtime": true, "p": true,
			},
		},
		"vet": {
			boolFlags:  map[string]bool{"v": true, "json": true},
			valueFlags: map[string]bool{"tags": true, "mod": true},
		},
		"build": {
			boolFlags:  map[string]bool{"race": true, "v": true, "trimpath": true},
			valueFlags: map[string]bool{"tags": true, "mod": true, "p": true},
		},
	}

	pytestFlagPolicy = flagPolicy{
		boolFlags:  map[string]bool{"q": true, "v": true, "vv": true, "x": true, "s": true, "disable-warnings": true, "no-header": true},
		valueFlags: map[string]bool{"k": true, "m": true, "tb": true, "maxfail": true},
	}

	cargoFlagPolicy = flagPolicy{
		boolFlags: map[string]bool{
			"q": true, "quiet": true, "v": true, "verbose": true, "lib": true, "bins": true,
			"tests": true, "all-targets": true, "workspace": true, "offline": true, "locked": true, "frozen": true,
		},
		valueFlags: map[string]bool{"p": true, "package": true, "test": true, "features": true},
	}

	genericSafeTestPolicy = flagPolicy{
		boolFlags:  map[string]bool{"q": true, "quiet": true, "v": true, "verbose": true, "run": true, "noEmit": true, "watch": false},
		valueFlags: map[string]bool{"t": true, "testNamePattern": true, "select": true, "ignore": true},
	}
)

// ValidateGraderCommand enforces a strict default-deny per-binary subcommand and flag allowlist.
func ValidateGraderCommand(argv []string) error {
	if len(argv) == 0 {
		return errors.New("allowlisted_cmd must be non-empty")
	}
	bin := argv[0]
	if strings.ContainsAny(bin, `/\`+"\x00") || !bareBinRe.MatchString(bin) {
		return fmt.Errorf("grader binary %q must be a bare allowlisted executable name without path separators", bin)
	}
	lowerBin := strings.ToLower(bin)
	if !AllowedGraderBinaries[lowerBin] {
		return fmt.Errorf("grader binary %q is not in default-deny allowlist (shell interpreters are forbidden)", bin)
	}
	for i, arg := range argv {
		if strings.ContainsRune(arg, '\x00') || hasControlChars(arg) {
			return fmt.Errorf("grader argv[%d] contains forbidden control characters", i)
		}
	}

	switch lowerBin {
	case "true", "false":
		if len(argv) != 1 {
			return fmt.Errorf("%s grader accepts no arguments", lowerBin)
		}
		return nil

	case "go":
		if len(argv) < 2 {
			return errors.New("go grader requires subcommand 'test', 'vet', or 'build'")
		}
		pol, ok := goSubcommandPolicies[argv[1]]
		if !ok {
			return fmt.Errorf("go subcommand %q is forbidden (allowed: test, vet, build)", argv[1])
		}
		return validateFlagsStrict("go "+argv[1], argv[2:], pol, false)

	case "python3":
		if len(argv) < 3 || argv[1] != "-m" || (argv[2] != "pytest" && argv[2] != "unittest") {
			return errors.New("python3 grader is strictly restricted to 'python3 -m pytest ...' or 'python3 -m unittest ...'")
		}
		return validateFlagsStrict("python3 -m "+argv[2], argv[3:], pytestFlagPolicy, false)

	case "pytest":
		return validateFlagsStrict("pytest", argv[1:], pytestFlagPolicy, false)

	case "cargo":
		if len(argv) < 2 || (argv[1] != "test" && argv[1] != "check" && argv[1] != "clippy") {
			return errors.New("cargo grader is strictly restricted to 'cargo test', 'cargo check', or 'cargo clippy'")
		}
		return validateFlagsStrict("cargo "+argv[1], argv[2:], cargoFlagPolicy, argv[1] == "test")

	case "npm", "pnpm", "yarn":
		if len(argv) < 2 || argv[1] != "test" {
			return fmt.Errorf("%s grader is strictly restricted to '%s test'", lowerBin, lowerBin)
		}
		return validateFlagsStrict(lowerBin+" test", argv[2:], flagPolicy{
			boolFlags: map[string]bool{"silent": true, "s": true},
		}, false)

	case "ruff":
		if len(argv) < 2 || argv[1] != "check" {
			return errors.New("ruff grader is strictly restricted to 'ruff check ...'")
		}
		return validateFlagsStrict("ruff check", argv[2:], genericSafeTestPolicy, false)

	case "golangci-lint":
		if len(argv) < 2 || argv[1] != "run" {
			return errors.New("golangci-lint grader is strictly restricted to 'golangci-lint run ...'")
		}
		return validateFlagsStrict("golangci-lint run", argv[2:], flagPolicy{
			boolFlags:  map[string]bool{"v": true, "fast": true},
			valueFlags: map[string]bool{"timeout": true},
		}, false)

	case "swift", "zig", "dotnet":
		if len(argv) < 2 || (argv[1] != "test" && argv[1] != "build") {
			return fmt.Errorf("%s grader is strictly restricted to '%s test' or '%s build'", lowerBin, lowerBin, lowerBin)
		}
		return validateFlagsStrict(lowerBin+" "+argv[1], argv[2:], flagPolicy{
			boolFlags: map[string]bool{"v": true, "quiet": true},
		}, false)

	case "jest", "vitest", "tsc", "ctest":
		return validateFlagsStrict(lowerBin, argv[1:], genericSafeTestPolicy, false)

	default:
		return fmt.Errorf("grader binary %q has no strict argument policy", bin)
	}
}

func validateFlagsStrict(label string, args []string, pol flagPolicy, allowDoubleDash bool) error {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			if !allowDoubleDash {
				return fmt.Errorf("%s does not permit '--' pass-through arguments", label)
			}
			// Only safe non-exec positional filters permitted after '--' (e.g. cargo test -- --nocapture).
			for _, tail := range args[i+1:] {
				if tail == "--nocapture" {
					continue
				}
				if strings.HasPrefix(tail, "-") {
					return fmt.Errorf("%s disallowed pass-through flag %q", label, tail)
				}
				if err := validatePositionalTarget(label, tail); err != nil {
					return err
				}
			}
			return nil
		}
		if !strings.HasPrefix(arg, "-") {
			if err := validatePositionalTarget(label, arg); err != nil {
				return err
			}
			continue
		}

		// Strip 1 or 2 leading dashes.
		trimmed := strings.TrimPrefix(arg, "-")
		trimmed = strings.TrimPrefix(trimmed, "-")
		if trimmed == "" {
			return fmt.Errorf("%s invalid flag %q", label, arg)
		}
		name := trimmed
		hasEq := false
		if eq := strings.IndexByte(trimmed, '='); eq >= 0 {
			name = trimmed[:eq]
			hasEq = true
		}

		if pol.boolFlags[name] {
			if hasEq {
				val := trimmed[len(name)+1:]
				if val != "true" && val != "false" {
					return fmt.Errorf("%s boolean flag %q has invalid value %q", label, arg, val)
				}
			}
			continue
		}
		if pol.valueFlags[name] {
			if !hasEq {
				if i+1 >= len(args) {
					return fmt.Errorf("%s flag %q requires a value", label, arg)
				}
				i++
			}
			continue
		}
		return fmt.Errorf("%s flag %q is not in default-deny allowlist", label, arg)
	}
	return nil
}

func validatePositionalTarget(label, arg string) error {
	if strings.HasPrefix(arg, "@") || strings.HasPrefix(arg, "/") || strings.ContainsRune(arg, '\\') {
		return fmt.Errorf("%s positional target %q contains forbidden path or response-file syntax", label, arg)
	}
	for _, seg := range strings.Split(arg, "/") {
		if seg == ".." {
			return fmt.Errorf("%s positional target %q contains forbidden path escape", label, arg)
		}
	}
	return nil
}

// ValidateAgentCommand validates argv for sandboxed coding-agent CLI candidates.
func ValidateAgentCommand(argv []string) error {
	if len(argv) == 0 {
		return errors.New("agent_cmd must be non-empty when provider is 'agent'")
	}
	bin := argv[0]
	if strings.ContainsAny(bin, `/\`+"\x00") || !bareBinRe.MatchString(bin) {
		return fmt.Errorf("agent binary %q must be a bare allowlisted executable name", bin)
	}
	if !AllowedAgentBinaries[strings.ToLower(bin)] {
		return fmt.Errorf("agent binary %q is not in allowlist", bin)
	}
	for i, arg := range argv {
		if strings.ContainsRune(arg, '\x00') || hasControlChars(arg) {
			return fmt.Errorf("agent argv[%d] contains forbidden control characters", i)
		}
	}
	return nil
}

// ValidateLocalEndpoint enforces strict loopback-only URLs for local Ollama / MLX providers.
func ValidateLocalEndpoint(rawURL string) error {
	u, err := parseStrictURL(rawURL)
	if err != nil {
		return err
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("unsupported scheme %q (must be http or https)", u.Scheme)
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return errors.New("endpoint hostname is required")
	}
	if !IsExplicitLoopbackHost(host) {
		return fmt.Errorf("SSRF blocked: local provider host %q must be loopback (127.0.0.1, ::1, or localhost)", host)
	}
	return nil
}

// ValidateRemoteOrLoopbackEndpoint enforces HTTPS for remote endpoints (blocking private/CGNAT/NAT64/IMDS IPs)
// while permitting HTTP only on explicit loopback addresses for local test servers.
func ValidateRemoteOrLoopbackEndpoint(rawURL string) error {
	u, err := parseStrictURL(rawURL)
	if err != nil {
		return err
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return errors.New("endpoint hostname is required")
	}

	if IsExplicitLoopbackHost(host) {
		if u.Scheme != "http" && u.Scheme != "https" {
			return fmt.Errorf("unsupported scheme %q", u.Scheme)
		}
		return nil
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if IsRestrictedRemoteIP(addr) {
			return fmt.Errorf("SSRF blocked: private/CGNAT/NAT64/IMDS IP %q is forbidden", host)
		}
	}
	if u.Scheme != "https" {
		return fmt.Errorf("remote BYO-key endpoint %q must use https://", rawURL)
	}
	return nil
}

func parseStrictURL(rawURL string) (*url.URL, error) {
	if strings.TrimSpace(rawURL) == "" || hasControlChars(rawURL) {
		return nil, errors.New("endpoint URL is empty or contains control characters")
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("invalid endpoint URL: %w", err)
	}
	if u.User != nil {
		return nil, errors.New("embedded URL credentials (userinfo) are forbidden; use locksmith_key")
	}
	if u.Fragment != "" || u.RawQuery != "" {
		return nil, errors.New("endpoint URL must not contain query parameters or fragments")
	}
	if p := u.Port(); p != "" {
		if _, err := net.LookupPort("tcp", p); err != nil {
			return nil, fmt.Errorf("invalid endpoint port %q: %w", p, err)
		}
	}
	return u, nil
}

// ValidateGitRef rejects option-injection refs and traversal sequences.
func ValidateGitRef(ref string) error {
	if !gitRefRe.MatchString(ref) {
		return fmt.Errorf("%w: invalid base_ref %q", ErrValidation, ref)
	}
	if strings.Contains(ref, "..") || strings.Contains(ref, "@{") || strings.HasPrefix(ref, "-") {
		return fmt.Errorf("%w: unsafe base_ref %q", ErrValidation, ref)
	}
	return nil
}

// ValidateRelativeSafePath rejects absolute paths, parent traversal, leading hyphens, and control chars.
func ValidateRelativeSafePath(p string) error {
	if strings.TrimSpace(p) == "" || strings.ContainsRune(p, '\x00') || hasControlChars(p) {
		return errors.New("path is empty or contains control characters")
	}
	if strings.HasPrefix(p, "-") {
		return fmt.Errorf("path %q must not start with '-'", p)
	}
	if filepath.IsAbs(p) || strings.HasPrefix(p, "/") || strings.HasPrefix(p, `\`) {
		return fmt.Errorf("absolute path %q is forbidden", p)
	}
	if strings.ContainsRune(p, '\\') || (len(p) >= 2 && p[1] == ':') {
		return fmt.Errorf("unsafe path syntax %q", p)
	}
	clean := filepath.ToSlash(filepath.Clean(p))
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || strings.Contains(clean, "/../") {
		return fmt.Errorf("path traversal %q is forbidden", p)
	}
	return nil
}

// IsSensitiveRepoPath returns true for .git, .env*, or .github/workflows at ANY depth (case-insensitive).
func IsSensitiveRepoPath(p string) bool {
	slash := strings.ToLower(filepath.ToSlash(filepath.Clean(p)))
	parts := strings.Split(slash, "/")
	for i, seg := range parts {
		if seg == ".git" || seg == ".env" || strings.HasPrefix(seg, ".env.") {
			return true
		}
		if seg == ".github" && i+1 < len(parts) && parts[i+1] == "workflows" {
			return true
		}
	}
	return false
}

func hasControlChars(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) {
			return true
		}
		switch r {
		case 0x061C, 0x200E, 0x200F, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069:
			return true
		}
	}
	return false
}

func parseGlobPatterns(expr string) ([]string, error) {
	parts := strings.Split(expr, ",")
	patterns := make([]string, 0, len(parts))
	for _, raw := range parts {
		p := strings.TrimSpace(raw)
		if p == "" {
			return nil, fmt.Errorf("%w: empty pattern in filter %q", ErrValidation, expr)
		}
		if strings.ContainsRune(p, '/') || hasControlChars(p) {
			return nil, fmt.Errorf("%w: invalid glob pattern %q", ErrValidation, p)
		}
		if _, err := path.Match(p, "probe"); err != nil {
			return nil, fmt.Errorf("%w: malformed glob pattern %q: %v", ErrValidation, p, err)
		}
		patterns = append(patterns, p)
	}
	if len(patterns) == 0 {
		return nil, fmt.Errorf("%w: filter expression is empty", ErrValidation)
	}
	return patterns, nil
}

func filterByGlob[T any](items []T, expr string, kind string, idFn func(T) string) ([]T, error) {
	patterns, err := parseGlobPatterns(expr)
	if err != nil {
		return nil, err
	}
	out := make([]T, 0, len(items))
	for _, item := range items {
		id := idFn(item)
		matched := false
		for _, p := range patterns {
			ok, matchErr := path.Match(p, id)
			if matchErr != nil {
				return nil, fmt.Errorf("%w: malformed %s glob %q: %v", ErrValidation, kind, p, matchErr)
			}
			if ok {
				matched = true
				break
			}
		}
		if matched {
			out = append(out, item)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: zero %ss matched filter %q", ErrValidation, kind, expr)
	}
	return out, nil
}

// FilterCandidates returns the subset of candidates whose IDs match any comma-separated path.Match glob in expr,
// preserving original suite order and failing closed if no candidates match or any pattern is invalid.
func FilterCandidates(cands []Candidate, expr string) ([]Candidate, error) {
	return filterByGlob(cands, expr, "candidate", func(c Candidate) string { return c.ID })
}

// FilterTasks returns the subset of tasks whose IDs match any comma-separated path.Match glob in expr,
// preserving original suite order and failing closed if no tasks match or any pattern is invalid.
func FilterTasks(tasks []Task, expr string) ([]Task, error) {
	return filterByGlob(tasks, expr, "task", func(t Task) string { return t.ID })
}
