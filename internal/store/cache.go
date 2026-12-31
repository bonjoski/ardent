package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/bonjoski/tinmind/pkg/redact"
)

// GetTrialCache looks up a deterministic trial cache record by SHA-256 cacheKey.
func (s *Store) GetTrialCache(cacheKey string) (*TrialCacheEntry, bool, error) {
	if strings.TrimSpace(cacheKey) == "" {
		return nil, false, nil
	}
	row := s.db.QueryRowContext(context.Background(),
		`SELECT cache_key, candidate_id, task_id, commit_sha, passed, exit_code, prompt_tokens, output_tokens, diff_lines, failure_reason, diff_excerpt, created_at
		 FROM trial_cache WHERE cache_key = ?`, cacheKey,
	)
	var e TrialCacheEntry
	var passedInt int
	var createdStr string
	err := row.Scan(
		&e.CacheKey, &e.CandidateID, &e.TaskID, &e.CommitSHA, &passedInt, &e.ExitCode,
		&e.PromptTokens, &e.OutputTokens, &e.DiffLines, &e.FailureReason, &e.DiffExcerpt, &createdStr,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	e.Passed = passedInt != 0
	if ts, parseErr := time.Parse(time.RFC3339Nano, createdStr); parseErr == nil {
		e.CreatedAt = ts
	}
	return &e, true, nil
}

// PutTrialCache scrubs secrets from text excerpts and persists a deterministic trial cache entry.
func (s *Store) PutTrialCache(entry TrialCacheEntry, extraSecrets ...string) error {
	if strings.TrimSpace(entry.CacheKey) == "" {
		return errors.New("trial cache key is required")
	}
	if entry.CreatedAt.IsZero() {
		entry.CreatedAt = time.Now().UTC()
	}
	passedInt := 0
	if entry.Passed {
		passedInt = 1
	}
	reason := truncateBytes(redact.ScrubText(entry.FailureReason, extraSecrets...), MaxStoredExcerptBytes)
	diffEx := truncateBytes(redact.ScrubText(entry.DiffExcerpt, extraSecrets...), MaxStoredExcerptBytes)

	_, err := s.db.ExecContext(context.Background(),
		`INSERT INTO trial_cache (cache_key, candidate_id, task_id, commit_sha, passed, exit_code, prompt_tokens, output_tokens, diff_lines, failure_reason, diff_excerpt, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(cache_key) DO UPDATE SET
		   candidate_id = excluded.candidate_id,
		   task_id = excluded.task_id,
		   commit_sha = excluded.commit_sha,
		   passed = excluded.passed,
		   exit_code = excluded.exit_code,
		   prompt_tokens = excluded.prompt_tokens,
		   output_tokens = excluded.output_tokens,
		   diff_lines = excluded.diff_lines,
		   failure_reason = excluded.failure_reason,
		   diff_excerpt = excluded.diff_excerpt,
		   created_at = excluded.created_at`,
		entry.CacheKey,
		entry.CandidateID,
		entry.TaskID,
		entry.CommitSHA,
		passedInt,
		entry.ExitCode,
		entry.PromptTokens,
		entry.OutputTokens,
		entry.DiffLines,
		reason,
		diffEx,
		entry.CreatedAt.UTC().Format(fixedUTCNano),
	)
	return err
}

// TrialCacheStats returns entry count, approximate stored bytes, and oldest/newest timestamps for trial_cache.
func (s *Store) TrialCacheStats() (*CacheStats, error) {
	var stats CacheStats
	row := s.db.QueryRowContext(context.Background(),
		`SELECT COUNT(*),
		        COALESCE(SUM(LENGTH(cache_key) + LENGTH(candidate_id) + LENGTH(task_id) + LENGTH(commit_sha) + LENGTH(failure_reason) + LENGTH(diff_excerpt) + LENGTH(created_at) + 48), 0),
		        COALESCE(MIN(created_at), ''),
		        COALESCE(MAX(created_at), '')
		 FROM trial_cache`,
	)
	if err := row.Scan(&stats.Entries, &stats.ApproxBytes, &stats.OldestAt, &stats.NewestAt); err != nil {
		return nil, err
	}
	return &stats, nil
}

// ClearTrialCache truncates all entries in trial_cache and returns the number of removed entries.
func (s *Store) ClearTrialCache() (int64, error) {
	res, err := s.db.ExecContext(context.Background(), `DELETE FROM trial_cache`)
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	return n, nil
}
