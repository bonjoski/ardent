package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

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
			return "", fmt.Errorf("%w: invalid ARDENT_DB: %w", ErrUnsafeStorePath, err)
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
		return fmt.Sprintf("ar-%s-%08x", time.Now().UTC().Format("20060102"), uint32(time.Now().UnixNano()&0xffffffff)) //nolint:gosec // G115: masked to low 32 bits for fallback ID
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
		return fmt.Errorf("%w: %w", ErrUnsafeStorePath, err)
	}
	if chkErr := checkNoSymlinkIfExists(filepath.Dir(abs)); chkErr != nil {
		return chkErr
	}
	if chkErr := checkNoSymlinkIfExists(abs); chkErr != nil {
		return chkErr
	}
	if mkErr := os.MkdirAll(abs, 0o700); mkErr != nil {
		return fmt.Errorf("%w: mkdir %q: %w", ErrUnsafeStorePath, abs, mkErr)
	}
	fi, err := os.Lstat(abs)
	if err != nil {
		return fmt.Errorf("%w: lstat %q: %w", ErrUnsafeStorePath, abs, err)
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
		return fmt.Errorf("%w: lstat %q: %w", ErrUnsafeStorePath, p, err)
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
		return nil, fmt.Errorf("%w: %w", ErrUnsafeStorePath, err)
	}
	if dirErr := EnsureSafeDir(filepath.Dir(abs)); dirErr != nil {
		return nil, dirErr
	}
	// Refuse symlinked DB file or companion WAL/SHM files.
	for _, candidate := range []string{abs, abs + "-wal", abs + "-shm"} {
		if chkErr := checkNoSymlinkIfExists(candidate); chkErr != nil {
			return nil, chkErr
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
	ctx := context.Background()
	if _, err := db.ExecContext(ctx, schema); err != nil {
		return fmt.Errorf("migrate evals.db: %w", err)
	}
	return ensureTrialPhaseColumns(ctx, db)
}

func ensureTrialPhaseColumns(ctx context.Context, db *sql.DB) error {
	// Serialize schema inspection + ALTER TABLE across concurrent ardent processes.
	if _, err := db.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		return fmt.Errorf("begin trials schema migration: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = db.ExecContext(ctx, `ROLLBACK`)
		}
	}()

	rows, err := db.QueryContext(ctx, `PRAGMA table_info(trials)`)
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
		if _, err := db.ExecContext(ctx, col.ddl); err != nil {
			return fmt.Errorf("add column %s to trials: %w", col.name, err)
		}
	}
	if _, err := db.ExecContext(ctx, `COMMIT`); err != nil {
		return fmt.Errorf("commit trials schema migration: %w", err)
	}
	committed = true
	return nil
}
