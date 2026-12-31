package suite

import (
	"fmt"
	"io"
	"os"
	"strings"
)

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
			return fmt.Errorf("%w: candidate %q: %w", ErrValidation, c.ID, err)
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
			return fmt.Errorf("%w: candidate %q: %w", ErrValidation, c.ID, err)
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
			return fmt.Errorf("%w: candidate %q: %w", ErrValidation, c.ID, err)
		}
		if err := validateModelName(c.ID, c.Model); err != nil {
			return err
		}
		if c.LocksmithKey != "" && !ValidateLocksmithKey(c.LocksmithKey) {
			return fmt.Errorf("%w: candidate %q: invalid locksmith_key %q", ErrValidation, c.ID, c.LocksmithKey)
		}
	case "agent":
		if err := ValidateAgentCommand(c.AgentCmd); err != nil {
			return fmt.Errorf("%w: candidate %q: %w", ErrValidation, c.ID, err)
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
			return fmt.Errorf("%w: candidate %q prompt_file: %w", ErrValidation, c.ID, err)
		}
		if baseDir != "" {
			data, err := readConfinedFile(baseDir, c.PromptFile, MaxPromptFileBytes)
			if err != nil {
				return fmt.Errorf("%w: candidate %q prompt_file %q: %w", ErrValidation, c.ID, c.PromptFile, err)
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
	defer func() { _ = root.Close() }()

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
	defer func() { _ = f.Close() }()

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
				return fmt.Errorf("%w: task %q context_files %q: %w", ErrValidation, t.ID, cf, err)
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
			return fmt.Errorf("%w: task %q allowed_paths %q: %w", ErrValidation, taskID, ap, err)
		}
	}

	switch g.Type {
	case "command":
		if len(g.JSONAssertions) > 0 {
			return fmt.Errorf("%w: task %q json_assertions is only allowed when grader.type is 'json-schema'", ErrValidation, taskID)
		}
		if err := ValidateGraderCommand(g.AllowlistedCmd); err != nil {
			return fmt.Errorf("%w: task %q grader: %w", ErrValidation, taskID, err)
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
			return fmt.Errorf("%w: task %q %w", ErrValidation, taskID, err)
		}
	default:
		return fmt.Errorf("%w: task %q unsupported grader type %q (allowed: command, json-schema)", ErrValidation, taskID, g.Type)
	}
	return nil
}
