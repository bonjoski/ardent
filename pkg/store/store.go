package store

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/bonjoski/tinmind/pkg/redact"
	_ "modernc.org/sqlite"
)

const (
	// MaxStoredExcerptBytes caps persisted diff/failure excerpts per trial.
	MaxStoredExcerptBytes = 16 * 1024
	// fixedUTCNano ensures fixed-width lexicographic ordering in SQLite TEXT columns
	// (RFC3339Nano drops trailing zeros and causes '.1Z' to sort before 'Z').
	fixedUTCNano = "2006-01-02T15:04:05.000000000Z"
)

var (
	ErrUnsafeStorePath = errors.New("security violation: unsafe store path")
	ErrSymlinkRefused  = errors.New("security violation: symlink refused fail-closed")
	ErrRunNotFound     = errors.New("eval run not found")
)

// Run represents a single invocation of `ardent run`.
type Run struct {
	RunID        string    `json:"run_id"`
	SuiteName    string    `json:"suite_name"`
	Repo         string    `json:"repo"`
	BaseRef      string    `json:"base_ref"`
	Sandbox      string    `json:"sandbox"`
	StartedAt    time.Time `json:"started_at"`
	FinishedAt   time.Time `json:"finished_at,omitempty"`
	Status       string    `json:"status"`
	TotalTrials  int       `json:"total_trials"`
	PassedTrials int       `json:"passed_trials"`
}

// TrialResult captures deterministic metrics for one (Task x Candidate x Attempt) execution.
type TrialResult struct {
	RunID             string        `json:"run_id"`
	TaskID            string        `json:"task_id"`
	CandidateID       string        `json:"candidate_id"`
	Attempt           int           `json:"attempt"`
	Passed            bool          `json:"passed"`
	ExitCode          int           `json:"exit_code"`
	Duration          time.Duration `json:"duration_ns"`
	InferenceDuration time.Duration `json:"inference_duration_ns"`
	GradeDuration     time.Duration `json:"grade_duration_ns"`
	PromptTokens      int           `json:"prompt_tokens"`
	OutputTokens      int           `json:"output_tokens"`
	DiffLines         int           `json:"diff_lines"`
	Cached            bool          `json:"cached,omitempty"`
	TraceID           string        `json:"trace_id,omitempty"`
	FailureReason     string        `json:"failure_reason,omitempty"`
	DiffExcerpt       string        `json:"diff_excerpt,omitempty"`
	CreatedAt         time.Time     `json:"created_at"`
}

// CandidateSummary aggregates leaderboard stats for one candidate inside a run.
type CandidateSummary struct {
	CandidateID   string  `json:"candidate_id"`
	TotalTrials   int     `json:"total_trials"`
	PassedTrials  int     `json:"passed_trials"`
	PassRate      float64 `json:"pass_rate"`
	PassAt1       float64 `json:"pass_at_1"`
	AvgDurationMs float64 `json:"avg_duration_ms"`
	TokensPerSec  float64 `json:"tokens_per_sec"`
	AvgDiffLines  float64 `json:"avg_diff_lines"`
}

// ComparisonRow captures the delta between Run A and Run B for a candidate (or overall).
type ComparisonRow struct {
	CandidateID    string  `json:"candidate_id"`
	PassRateA      float64 `json:"pass_rate_a"`
	PassRateB      float64 `json:"pass_rate_b"`
	DeltaPassRate  float64 `json:"delta_pass_rate"`
	PassAt1A       float64 `json:"pass_at_1_a"`
	PassAt1B       float64 `json:"pass_at_1_b"`
	AvgMsA         float64 `json:"avg_ms_a"`
	AvgMsB         float64 `json:"avg_ms_b"`
	DeltaMs        float64 `json:"delta_ms"`
	AvgDiffLinesA  float64 `json:"avg_diff_lines_a"`
	AvgDiffLinesB  float64 `json:"avg_diff_lines_b"`
	DeltaDiffLines float64 `json:"delta_diff_lines"`
}

// TrialCacheEntry represents a deterministic SHA-256 content-addressed trial cache record.
type TrialCacheEntry struct {
	CacheKey      string    `json:"cache_key"`
	CandidateID   string    `json:"candidate_id"`
	TaskID        string    `json:"task_id"`
	CommitSHA     string    `json:"commit_sha"`
	Passed        bool      `json:"passed"`
	ExitCode      int       `json:"exit_code"`
	PromptTokens  int       `json:"prompt_tokens"`
	OutputTokens  int       `json:"output_tokens"`
	DiffLines     int       `json:"diff_lines"`
	FailureReason string    `json:"failure_reason,omitempty"`
	DiffExcerpt   string    `json:"diff_excerpt,omitempty"`
	CreatedAt     time.Time `json:"created_at"`
}

// CacheStats summarizes the contents of the trial_cache table.
type CacheStats struct {
	Entries     int64  `json:"entries"`
	ApproxBytes int64  `json:"approx_bytes"`
	OldestAt    string `json:"oldest_at,omitempty"`
	NewestAt    string `json:"newest_at,omitempty"`
}

// Store persists eval runs and redacted trial metrics in a local SQLite WAL database.
type Store struct {
	db   *sql.DB
	path string
}

// DefaultDBPath returns ARDENT_DB if set, otherwise ~/.ardent/evals.db.
func DefaultDBPath() (string, error) {
	if env := strings.TrimSpace(os.Getenv("ARDENT_DB")); env != "" {
		abs, err := filepath.Abs(env)
		if err != nil {
			return "", fmt.Errorf("%w: invalid ARDENT_DB: %v", ErrUnsafeStorePath, err)
		}
		return abs, nil
	}
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return "", fmt.Errorf("%w: cannot determine home directory", ErrUnsafeStorePath)
	}
	return filepath.Join(home, ".ardent", "evals.db"), nil
}

// NewRunID generates a collision-resistant local run identifier (ar-YYYYMMDD-<8-hex>).
func NewRunID() string {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("ar-%s-%08x", time.Now().UTC().Format("20060102"), uint32(time.Now().UnixNano()))
	}
	return fmt.Sprintf("ar-%s-%s", time.Now().UTC().Format("20060102"), hex.EncodeToString(b[:]))
}

// EnsureSafeDir creates (0700) and verifies ownership/permissions/non-symlink status on dir.
func EnsureSafeDir(dir string) error {
	if strings.TrimSpace(dir) == "" {
		return fmt.Errorf("%w: empty directory", ErrUnsafeStorePath)
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUnsafeStorePath, err)
	}
	if err := checkNoSymlinkIfExists(filepath.Dir(abs)); err != nil {
		return err
	}
	if err := checkNoSymlinkIfExists(abs); err != nil {
		return err
	}
	if err := os.MkdirAll(abs, 0o700); err != nil {
		return fmt.Errorf("%w: mkdir %q: %v", ErrUnsafeStorePath, abs, err)
	}
	fi, err := os.Lstat(abs)
	if err != nil {
		return fmt.Errorf("%w: lstat %q: %v", ErrUnsafeStorePath, abs, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: %q is a symlink", ErrSymlinkRefused, abs)
	}
	if !fi.IsDir() {
		return fmt.Errorf("%w: %q is not a directory", ErrUnsafeStorePath, abs)
	}
	return verifyOwnershipAndPerms(abs, fi)
}

func checkNoSymlinkIfExists(p string) error {
	fi, err := os.Lstat(p)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("%w: lstat %q: %v", ErrUnsafeStorePath, p, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: %q is a symlink", ErrSymlinkRefused, p)
	}
	return nil
}

// Open initializes (or opens) the SQLite WAL leaderboard database with fail-closed file safety.
func Open(dbPath string) (*Store, error) {
	if strings.TrimSpace(dbPath) == "" {
		var err error
		dbPath, err = DefaultDBPath()
		if err != nil {
			return nil, err
		}
	}
	abs, err := filepath.Abs(dbPath)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnsafeStorePath, err)
	}
	if err := EnsureSafeDir(filepath.Dir(abs)); err != nil {
		return nil, err
	}
	// Refuse symlinked DB file or companion WAL/SHM files.
	for _, candidate := range []string{abs, abs + "-wal", abs + "-shm"} {
		if err := checkNoSymlinkIfExists(candidate); err != nil {
			return nil, err
		}
	}

	dsnURL := &url.URL{
		Scheme:   "file",
		Path:     filepath.ToSlash(abs),
		RawQuery: "_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)&_pragma=synchronous(NORMAL)",
	}
	db, err := sql.Open("sqlite", dsnURL.String())
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	// Single-writer WAL pool prevents SQLITE_BUSY under concurrent N=8 writers.
	db.SetMaxOpenConns(1)

	if err := migrate(db); err != nil {
		_ = db.Close()
		return nil, err
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(abs, 0o600); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("chmod sqlite db %q: %w", abs, err)
		}
	}
	return &Store{db: db, path: abs}, nil
}

// Close closes the underlying SQLite connection.
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

// Path returns the resolved database path.
func (s *Store) Path() string {
	return s.path
}

func migrate(db *sql.DB) error {
	const schema = `
CREATE TABLE IF NOT EXISTS runs (
	run_id        TEXT PRIMARY KEY,
	suite_name    TEXT NOT NULL,
	repo          TEXT NOT NULL,
	base_ref      TEXT NOT NULL,
	sandbox       TEXT NOT NULL,
	started_at    TEXT NOT NULL,
	finished_at   TEXT NOT NULL DEFAULT '',
	status        TEXT NOT NULL DEFAULT 'running',
	total_trials  INTEGER NOT NULL DEFAULT 0,
	passed_trials INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS trials (
	id             INTEGER PRIMARY KEY AUTOINCREMENT,
	run_id         TEXT NOT NULL,
	task_id        TEXT NOT NULL,
	candidate_id   TEXT NOT NULL,
	attempt        INTEGER NOT NULL,
	passed         INTEGER NOT NULL,
	exit_code      INTEGER NOT NULL,
	duration_ms    INTEGER NOT NULL,
	inference_ms   INTEGER NOT NULL DEFAULT 0,
	grade_ms       INTEGER NOT NULL DEFAULT 0,
	prompt_tokens  INTEGER NOT NULL DEFAULT 0,
	output_tokens  INTEGER NOT NULL DEFAULT 0,
	diff_lines     INTEGER NOT NULL DEFAULT 0,
	cached         INTEGER NOT NULL DEFAULT 0,
	trace_id       TEXT NOT NULL DEFAULT '',
	failure_reason TEXT NOT NULL DEFAULT '',
	diff_excerpt   TEXT NOT NULL DEFAULT '',
	created_at     TEXT NOT NULL,
	FOREIGN KEY(run_id) REFERENCES runs(run_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_trials_run_id ON trials(run_id);
CREATE INDEX IF NOT EXISTS idx_trials_run_cand ON trials(run_id, candidate_id);

CREATE TABLE IF NOT EXISTS trial_cache (
	cache_key      TEXT PRIMARY KEY,
	candidate_id   TEXT NOT NULL DEFAULT '',
	task_id        TEXT NOT NULL DEFAULT '',
	commit_sha     TEXT NOT NULL,
	passed         INTEGER NOT NULL,
	exit_code      INTEGER NOT NULL,
	prompt_tokens  INTEGER NOT NULL DEFAULT 0,
	output_tokens  INTEGER NOT NULL DEFAULT 0,
	diff_lines     INTEGER NOT NULL DEFAULT 0,
	failure_reason TEXT NOT NULL DEFAULT '',
	diff_excerpt   TEXT NOT NULL DEFAULT '',
	created_at     TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_trial_cache_created_at ON trial_cache(created_at);
`
	if _, err := db.Exec(schema); err != nil {
		return fmt.Errorf("migrate evals.db: %w", err)
	}
	return ensureTrialPhaseColumns(db)
}

func ensureTrialPhaseColumns(db *sql.DB) error {
	// Serialize schema inspection + ALTER TABLE across concurrent ardent processes.
	if _, err := db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return fmt.Errorf("begin trials schema migration: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = db.Exec(`ROLLBACK`)
		}
	}()

	rows, err := db.Query(`PRAGMA table_info(trials)`)
	if err != nil {
		return fmt.Errorf("inspect trials schema: %w", err)
	}
	cols := make(map[string]bool)
	for rows.Next() {
		var (
			cid       int
			name      string
			colType   string
			notNull   int
			dfltValue sql.NullString
			pk        int
		)
		if err := rows.Scan(&cid, &name, &colType, &notNull, &dfltValue, &pk); err != nil {
			_ = rows.Close()
			return fmt.Errorf("scan trials schema: %w", err)
		}
		cols[name] = true
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fmt.Errorf("iterate trials schema: %w", err)
	}
	// Close cursor before issuing ALTER TABLE on the single-connection WAL pool.
	if err := rows.Close(); err != nil {
		return fmt.Errorf("close trials schema cursor: %w", err)
	}

	for _, col := range []struct {
		name string
		ddl  string
	}{
		{name: "inference_ms", ddl: `ALTER TABLE trials ADD COLUMN inference_ms INTEGER NOT NULL DEFAULT 0`},
		{name: "grade_ms", ddl: `ALTER TABLE trials ADD COLUMN grade_ms INTEGER NOT NULL DEFAULT 0`},
		{name: "cached", ddl: `ALTER TABLE trials ADD COLUMN cached INTEGER NOT NULL DEFAULT 0`},
	} {
		if cols[col.name] {
			continue
		}
		if _, err := db.Exec(col.ddl); err != nil {
			return fmt.Errorf("add column %s to trials: %w", col.name, err)
		}
	}
	if _, err := db.Exec(`COMMIT`); err != nil {
		return fmt.Errorf("commit trials schema migration: %w", err)
	}
	committed = true
	return nil
}

// CreateRun inserts a new eval run header.
func (s *Store) CreateRun(r Run, extraSecrets ...string) error {
	if r.StartedAt.IsZero() {
		r.StartedAt = time.Now().UTC()
	}
	if r.Status == "" {
		r.Status = "running"
	}
	_, err := s.db.Exec(
		`INSERT INTO runs (run_id, suite_name, repo, base_ref, sandbox, started_at, status, total_trials, passed_trials)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		r.RunID,
		redact.ScrubText(r.SuiteName, extraSecrets...),
		redact.ScrubText(r.Repo, extraSecrets...),
		redact.ScrubText(r.BaseRef, extraSecrets...),
		r.Sandbox,
		r.StartedAt.UTC().Format(time.RFC3339Nano),
		r.Status,
		r.TotalTrials,
		r.PassedTrials,
	)
	return err
}

// FinishRun marks a run completed and updates aggregate counts.
func (s *Store) FinishRun(runID, status string, total, passed int) error {
	_, err := s.db.Exec(
		`UPDATE runs SET finished_at = ?, status = ?, total_trials = ?, passed_trials = ? WHERE run_id = ?`,
		time.Now().UTC().Format(time.RFC3339Nano),
		status,
		total,
		passed,
		runID,
	)
	return err
}

// RecordTrial scrubs secrets from text fields and inserts a deterministic trial row.
func (s *Store) RecordTrial(tr TrialResult, extraSecrets ...string) error {
	if tr.CreatedAt.IsZero() {
		tr.CreatedAt = time.Now().UTC()
	}
	passedInt := 0
	if tr.Passed {
		passedInt = 1
	}
	cachedInt := 0
	if tr.Cached {
		cachedInt = 1
	}
	reason := truncateBytes(redact.ScrubText(tr.FailureReason, extraSecrets...), MaxStoredExcerptBytes)
	diffEx := truncateBytes(redact.ScrubText(tr.DiffExcerpt, extraSecrets...), MaxStoredExcerptBytes)

	_, err := s.db.Exec(
		`INSERT INTO trials (run_id, task_id, candidate_id, attempt, passed, exit_code, duration_ms, inference_ms, grade_ms, prompt_tokens, output_tokens, diff_lines, cached, trace_id, failure_reason, diff_excerpt, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		tr.RunID,
		tr.TaskID,
		tr.CandidateID,
		tr.Attempt,
		passedInt,
		tr.ExitCode,
		durationMsNonNeg(tr.Duration),
		durationMsNonNeg(tr.InferenceDuration),
		durationMsNonNeg(tr.GradeDuration),
		tr.PromptTokens,
		tr.OutputTokens,
		tr.DiffLines,
		cachedInt,
		tr.TraceID,
		reason,
		diffEx,
		tr.CreatedAt.UTC().Format(time.RFC3339Nano),
	)
	return err
}

// GetTrialCache looks up a deterministic trial cache record by SHA-256 cacheKey.
func (s *Store) GetTrialCache(cacheKey string) (*TrialCacheEntry, bool, error) {
	if strings.TrimSpace(cacheKey) == "" {
		return nil, false, nil
	}
	row := s.db.QueryRow(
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

	_, err := s.db.Exec(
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
	row := s.db.QueryRow(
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
	res, err := s.db.Exec(`DELETE FROM trial_cache`)
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	return n, nil
}

func durationMsNonNeg(d time.Duration) int64 {
	ms := d.Milliseconds()
	if ms < 0 {
		return 0
	}
	return ms
}

// GetRun returns metadata for a single run ID.
func (s *Store) GetRun(runID string) (*Run, error) {
	row := s.db.QueryRow(
		`SELECT run_id, suite_name, repo, base_ref, sandbox, started_at, finished_at, status, total_trials, passed_trials
		 FROM runs WHERE run_id = ?`, runID,
	)
	r, err := scanRun(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("%w: %s", ErrRunNotFound, runID)
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

// ListRuns returns recent runs ordered newest first.
func (s *Store) ListRuns(limit int) ([]Run, error) {
	if limit <= 0 || limit > 500 {
		limit = 25
	}
	rows, err := s.db.Query(
		`SELECT run_id, suite_name, repo, base_ref, sandbox, started_at, finished_at, status, total_trials, passed_trials
		 FROM runs ORDER BY started_at DESC LIMIT ?`, limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Run
	for rows.Next() {
		r, err := scanRun(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ListTrials returns all trial records belonging to runID.
func (s *Store) ListTrials(runID string) ([]TrialResult, error) {
	rows, err := s.db.Query(
		`SELECT run_id, task_id, candidate_id, attempt, passed, exit_code, duration_ms, inference_ms, grade_ms, prompt_tokens, output_tokens, diff_lines, cached, trace_id, failure_reason, diff_excerpt, created_at
		 FROM trials WHERE run_id = ? ORDER BY candidate_id, task_id, attempt`, runID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []TrialResult
	for rows.Next() {
		var tr TrialResult
		var passedInt, cachedInt int
		var durMs, infMs, gradeMs int64
		var createdStr string
		if err := rows.Scan(
			&tr.RunID, &tr.TaskID, &tr.CandidateID, &tr.Attempt, &passedInt,
			&tr.ExitCode, &durMs, &infMs, &gradeMs, &tr.PromptTokens, &tr.OutputTokens, &tr.DiffLines,
			&cachedInt, &tr.TraceID, &tr.FailureReason, &tr.DiffExcerpt, &createdStr,
		); err != nil {
			return nil, err
		}
		tr.Passed = passedInt != 0
		tr.Cached = cachedInt != 0
		tr.Duration = time.Duration(durMs) * time.Millisecond
		tr.InferenceDuration = time.Duration(infMs) * time.Millisecond
		tr.GradeDuration = time.Duration(gradeMs) * time.Millisecond
		if ts, err := time.Parse(time.RFC3339Nano, createdStr); err == nil {
			tr.CreatedAt = ts
		}
		out = append(out, tr)
	}
	return out, rows.Err()
}

// SummarizeRun computes per-candidate leaderboard metrics including unbiased pass@1.
func (s *Store) SummarizeRun(runID string) ([]CandidateSummary, error) {
	if _, err := s.GetRun(runID); err != nil {
		return nil, err
	}
	trials, err := s.ListTrials(runID)
	if err != nil {
		return nil, err
	}
	return SummarizeTrials(trials), nil
}

// SummarizeTrials aggregates trials into sorted per-candidate summaries.
func SummarizeTrials(trials []TrialResult) []CandidateSummary {
	type taskCounts struct {
		n int
		c int
	}
	type candAgg struct {
		total               int
		passed              int
		durMsSum            float64
		nonCachedDurMsSum   float64
		inferenceMsSum      float64
		inferenceOutTokens  int
		nonCachedOutTokens  int
		diffSum             int
		perTask             map[string]*taskCounts
	}

	byCand := make(map[string]*candAgg)
	for _, tr := range trials {
		agg, ok := byCand[tr.CandidateID]
		if !ok {
			agg = &candAgg{perTask: make(map[string]*taskCounts)}
			byCand[tr.CandidateID] = agg
		}
		agg.total++
		if tr.Passed {
			agg.passed++
		}
		durMs := float64(durationMsNonNeg(tr.Duration))
		infMs := durationMsNonNeg(tr.InferenceDuration)
		agg.durMsSum += durMs
		agg.inferenceMsSum += float64(infMs)
		if infMs > 0 {
			agg.inferenceOutTokens += tr.OutputTokens
		}
		if !tr.Cached {
			agg.nonCachedDurMsSum += durMs
			agg.nonCachedOutTokens += tr.OutputTokens
		}
		agg.diffSum += tr.DiffLines

		tc, ok := agg.perTask[tr.TaskID]
		if !ok {
			tc = &taskCounts{}
			agg.perTask[tr.TaskID] = tc
		}
		tc.n++
		if tr.Passed {
			tc.c++
		}
	}

	out := make([]CandidateSummary, 0, len(byCand))
	for cid, agg := range byCand {
		var passAt1Sum float64
		for _, tc := range agg.perTask {
			passAt1Sum += PassAtK(tc.n, tc.c, 1)
		}
		passAt1 := 0.0
		if len(agg.perTask) > 0 {
			passAt1 = passAt1Sum / float64(len(agg.perTask))
		}
		tps := 0.0
		if agg.inferenceMsSum > 0 && agg.inferenceOutTokens > 0 {
			tps = float64(agg.inferenceOutTokens) / (agg.inferenceMsSum / 1000.0)
		} else if agg.nonCachedDurMsSum > 0 && agg.nonCachedOutTokens > 0 {
			tps = float64(agg.nonCachedOutTokens) / (agg.nonCachedDurMsSum / 1000.0)
		}
		out = append(out, CandidateSummary{
			CandidateID:   cid,
			TotalTrials:   agg.total,
			PassedTrials:  agg.passed,
			PassRate:      float64(agg.passed) / float64(agg.total),
			PassAt1:       passAt1,
			AvgDurationMs: agg.durMsSum / float64(agg.total),
			TokensPerSec:  tps,
			AvgDiffLines:  float64(agg.diffSum) / float64(agg.total),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].PassRate != out[j].PassRate {
			return out[i].PassRate > out[j].PassRate
		}
		if out[i].AvgDurationMs != out[j].AvgDurationMs {
			return out[i].AvgDurationMs < out[j].AvgDurationMs
		}
		return out[i].CandidateID < out[j].CandidateID
	})
	return out
}

// CompareRuns computes side-by-side deltas between baseline runA and candidate runB.
func (s *Store) CompareRuns(runA, runB string) ([]ComparisonRow, error) {
	sumA, err := s.SummarizeRun(runA)
	if err != nil {
		return nil, err
	}
	sumB, err := s.SummarizeRun(runB)
	if err != nil {
		return nil, err
	}
	mapA := make(map[string]CandidateSummary, len(sumA))
	mapB := make(map[string]CandidateSummary, len(sumB))
	cands := make(map[string]bool)
	for _, x := range sumA {
		mapA[x.CandidateID] = x
		cands[x.CandidateID] = true
	}
	for _, x := range sumB {
		mapB[x.CandidateID] = x
		cands[x.CandidateID] = true
	}

	keys := make([]string, 0, len(cands))
	for k := range cands {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	rows := make([]ComparisonRow, 0, len(keys))
	for _, cid := range keys {
		a := mapA[cid]
		b := mapB[cid]
		rows = append(rows, ComparisonRow{
			CandidateID:    cid,
			PassRateA:      a.PassRate,
			PassRateB:      b.PassRate,
			DeltaPassRate:  b.PassRate - a.PassRate,
			PassAt1A:       a.PassAt1,
			PassAt1B:       b.PassAt1,
			AvgMsA:         a.AvgDurationMs,
			AvgMsB:         b.AvgDurationMs,
			DeltaMs:        b.AvgDurationMs - a.AvgDurationMs,
			AvgDiffLinesA:  a.AvgDiffLines,
			AvgDiffLinesB:  b.AvgDiffLines,
			DeltaDiffLines: b.AvgDiffLines - a.AvgDiffLines,
		})
	}
	return rows, nil
}

// PassAtK computes the unbiased Chen et al. pass@k estimator: 1 - C(n-c, k) / C(n, k).
func PassAtK(n, c, k int) float64 {
	if n <= 0 || k <= 0 || c <= 0 {
		return 0.0
	}
	if k > n {
		k = n
	}
	if n-c < k {
		return 1.0
	}
	prod := 1.0
	for i := 0; i < k; i++ {
		prod *= float64(n-c-i) / float64(n-i)
	}
	res := 1.0 - prod
	if math.IsNaN(res) || res < 0 {
		return 0.0
	}
	if res > 1 {
		return 1.0
	}
	return res
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanRun(sc rowScanner) (Run, error) {
	var r Run
	var startStr, finStr string
	if err := sc.Scan(
		&r.RunID, &r.SuiteName, &r.Repo, &r.BaseRef, &r.Sandbox,
		&startStr, &finStr, &r.Status, &r.TotalTrials, &r.PassedTrials,
	); err != nil {
		return r, err
	}
	if ts, err := time.Parse(time.RFC3339Nano, startStr); err == nil {
		r.StartedAt = ts
	}
	if finStr != "" {
		if ts, err := time.Parse(time.RFC3339Nano, finStr); err == nil {
			r.FinishedAt = ts
		}
	}
	return r, nil
}

func truncateBytes(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	return s[:maxBytes] + "\n...[truncated]"
}
