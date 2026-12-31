package runner

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/bonjoski/ardent/internal/sandbox"
	"github.com/bonjoski/ardent/internal/suite"
)

// IsCacheEligible reports whether candidate trials are deterministic direct-LLM calls safe for trial_cache.
// Only non-agent candidates with an explicit temperature == 0 are eligible.
func IsCacheEligible(c suite.Candidate) bool {
	return c.Provider != "agent" && c.Temperature != nil && *c.Temperature == 0
}

type cacheContextDigest struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

type trialCacheKeyPayload struct {
	Version      string               `json:"version"`
	CommitSHA    string               `json:"commit_sha"`
	Provider     string               `json:"provider"`
	Endpoint     string               `json:"endpoint"`
	Model        string               `json:"model"`
	SystemPrompt string               `json:"system_prompt"`
	Format       string               `json:"format"`
	MaxTokens    int                  `json:"max_tokens"`
	Think        string               `json:"think"`
	Temperature  string               `json:"temperature"`
	UserPrompt   string               `json:"user_prompt"`
	ContextFiles []cacheContextDigest `json:"context_files"`
	Grader       suite.GraderConfig   `json:"grader"`
}

// ComputeTrialCacheKey computes the deterministic SHA-256 content-addressed key for a trial.
func ComputeTrialCacheKey(commitSHA string, cand suite.Candidate, task suite.Task, userPrompt string, contextCache map[string]cachedContextFile) (string, error) {
	thinkStr := "nil"
	if cand.Think != nil {
		if *cand.Think {
			thinkStr = "true"
		} else {
			thinkStr = "false"
		}
	}
	ctxDigests := make([]cacheContextDigest, 0, len(task.ContextFiles))
	for _, rel := range task.ContextFiles {
		clean := canonicalContextPath(rel)
		entry, ok := contextCache[clean]
		if !ok {
			return "", fmt.Errorf("context file %q missing from run cache", clean)
		}
		if entry.err != nil {
			return "", entry.err
		}
		sum := sha256.Sum256(entry.data)
		ctxDigests = append(ctxDigests, cacheContextDigest{
			Path:   clean,
			SHA256: hex.EncodeToString(sum[:]),
		})
	}
	payload := trialCacheKeyPayload{
		Version:      "trial-cache-v1",
		CommitSHA:    commitSHA,
		Provider:     cand.Provider,
		Endpoint:     strings.TrimRight(strings.TrimSpace(cand.Endpoint), "/"),
		Model:        cand.Model,
		SystemPrompt: cand.ResolvedSystemPrompt,
		Format:       cand.Format,
		MaxTokens:    cand.MaxTokens,
		Think:        thinkStr,
		Temperature:  "0",
		UserPrompt:   userPrompt,
		ContextFiles: ctxDigests,
		Grader:       task.Grader,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

type cachedContextFile struct {
	data []byte
	err  error
}

func suiteNeedsCheckout(s *suite.Suite, candStates []*candidateState) bool {
	for _, t := range s.Tasks {
		if t.Grader.Type != "json-schema" {
			return true
		}
	}
	for _, cs := range candStates {
		if cs != nil && cs.initErr == nil && cs.preflightErr == nil && cs.candidate.Provider == "agent" {
			return true
		}
	}
	return false
}

func suiteHasCommandTask(s *suite.Suite) bool {
	for _, t := range s.Tasks {
		if t.Grader.Type == "command" {
			return true
		}
	}
	return false
}

func isLocalGraderExecutor(execImpl sandbox.Executor) bool {
	switch e := execImpl.(type) {
	case sandbox.LocalExecutor:
		return true
	case *sandbox.LocalExecutor:
		return e != nil
	default:
		return false
	}
}

func resolvedTempBaseDir() string {
	dir := os.TempDir()
	if resolved, err := filepath.EvalSymlinks(dir); err == nil && resolved != "" {
		return resolved
	}
	return dir
}

func canonicalContextPath(rel string) string {
	return filepath.ToSlash(filepath.Clean(rel))
}

func loadContextCacheFromGit(ctx context.Context, repoPath, commitSHA string, tasks []suite.Task) (map[string]cachedContextFile, error) {
	cache := make(map[string]cachedContextFile)
	for _, t := range tasks {
		for _, rel := range t.ContextFiles {
			clean := canonicalContextPath(rel)
			if _, seen := cache[clean]; seen {
				continue
			}
			data, err := sandbox.ReadGitBlob(ctx, repoPath, commitSHA, clean, MaxContextFileBytes)
			if err != nil && ctx.Err() != nil {
				return nil, ctx.Err()
			}
			cache[clean] = cachedContextFile{data: data, err: err}
		}
	}
	return cache, nil
}

func loadContextCacheFromSnapshot(ctx context.Context, snapshotDir string, tasks []suite.Task) (map[string]cachedContextFile, error) {
	cache := make(map[string]cachedContextFile)
	if !tasksHaveContextFiles(tasks) {
		return cache, nil
	}
	root, err := os.OpenRoot(snapshotDir)
	if err != nil {
		return nil, fmt.Errorf("open snapshot root: %w", err)
	}
	defer func() { _ = root.Close() }()

	for _, t := range tasks {
		for _, rel := range t.ContextFiles {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			clean := canonicalContextPath(rel)
			if _, seen := cache[clean]; seen {
				continue
			}
			data, readErr := readContextFileConfined(root, clean)
			cache[clean] = cachedContextFile{data: data, err: readErr}
		}
	}
	return cache, nil
}

func tasksHaveContextFiles(tasks []suite.Task) bool {
	for _, t := range tasks {
		if len(t.ContextFiles) > 0 {
			return true
		}
	}
	return false
}

func readContextFileConfined(root *os.Root, cleanRel string) ([]byte, error) {
	if err := suite.ValidateRelativeSafePath(cleanRel); err != nil {
		return nil, err
	}
	if suite.IsSensitiveRepoPath(cleanRel) {
		return nil, fmt.Errorf("restricted context file %q refused fail-closed", cleanRel)
	}
	fi, err := root.Lstat(cleanRel)
	if err != nil {
		return nil, fmt.Errorf("open context file %q: %w", cleanRel, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("context file %q is a symlink (refused fail-closed)", cleanRel)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("context file %q is not a regular file", cleanRel)
	}
	f, err := root.Open(cleanRel)
	if err != nil {
		return nil, fmt.Errorf("open context file %q: %w", cleanRel, err)
	}
	defer func() { _ = f.Close() }()
	data, readErr := io.ReadAll(io.LimitReader(f, MaxContextFileBytes+1))
	if readErr != nil {
		return nil, readErr
	}
	if int64(len(data)) > MaxContextFileBytes {
		return nil, fmt.Errorf("context file %q exceeds %d byte cap", cleanRel, MaxContextFileBytes)
	}
	return data, nil
}

func buildUserPrompt(contextCache map[string]cachedContextFile, t suite.Task) (string, error) {
	var b strings.Builder
	b.WriteString(t.Prompt)
	if len(t.ContextFiles) > 0 {
		b.WriteString("\n\nRepository context files:\n")
		for _, rel := range t.ContextFiles {
			clean := canonicalContextPath(rel)
			entry, ok := contextCache[clean]
			if !ok {
				return "", fmt.Errorf("context file %q missing from run cache", clean)
			}
			if entry.err != nil {
				return "", entry.err
			}
			fmt.Fprintf(&b, "\n--- FILE: %s ---\n%s\n", clean, string(entry.data))
		}
	}
	if t.Grader.Type == "command" {
		b.WriteString("\nReturn your fix as a clean unified diff (```diff ... ```) relative to the repository root. Do not modify test files.\n")
	}
	return b.String(), nil
}
