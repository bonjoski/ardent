package suite

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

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

	ErrValidation = errors.New("eval suite validation failed")
)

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
		return nil, fmt.Errorf("%w: resolve path: %w", ErrValidation, err)
	}
	dir := filepath.Dir(absPath)
	base := filepath.Base(absPath)
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("%w: open suite dir: %w", ErrValidation, err)
	}
	defer func() { _ = root.Close() }()

	fi, err := root.Lstat(base)
	if err != nil {
		return nil, fmt.Errorf("%w: stat suite file: %w", ErrValidation, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: suite file %q must not be a symlink", ErrValidation, path)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: suite file %q must be a regular file", ErrValidation, path)
	}

	f, err := root.Open(base)
	if err != nil {
		return nil, fmt.Errorf("%w: open suite file: %w", ErrValidation, err)
	}
	defer func() { _ = f.Close() }()

	raw, err := io.ReadAll(io.LimitReader(f, MaxSuiteFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: read suite file: %w", ErrValidation, err)
	}
	if int64(len(raw)) > MaxSuiteFileBytes {
		return nil, fmt.Errorf("%w: suite file exceeds %d byte cap", ErrValidation, MaxSuiteFileBytes)
	}

	return Parse(raw, dir)
}

// Parse decodes YAML bytes with strict KnownFields(true) and validates the Suite.
func Parse(raw []byte, baseDir string) (*Suite, error) {
	var s Suite
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&s); err != nil {
		return nil, fmt.Errorf("%w: yaml parse error: %w", ErrValidation, err)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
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
