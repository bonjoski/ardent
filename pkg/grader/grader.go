package grader

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/bonjoski/ardent/pkg/sandbox"
	"github.com/bonjoski/ardent/pkg/suite"
	"github.com/bonjoski/tinmind/pkg/redact"
	"github.com/bonjoski/tinmind/pkg/trace"
)

const (
	// MaxPatchBytes caps raw unified diff size at 2 MiB.
	MaxPatchBytes = 2 * 1024 * 1024
)

var (
	ErrTestTampering = errors.New("security violation: candidate attempted to modify protected test files")
	ErrIllegalInode  = errors.New("security violation: illegal inode detected in workspace")
	ErrUnsafePatch   = errors.New("security violation: unsafe or malformed unified diff rejected")
	ErrDiffTooLarge  = errors.New("policy violation: patch exceeds max_diff_lines")

	// Canonical strict allowlists for git diff file headers.
	gitModeHeaderRe  = regexp.MustCompile(`^(?:new file mode|deleted file mode|old mode|new mode) (100644|100755)$`)
	gitIndexHeaderRe = regexp.MustCompile(`^index [0-9a-fA-F]{4,64}\.\.[0-9a-fA-F]{4,64}(?: (100644|100755))?$`)
	hunkHeaderRe     = regexp.MustCompile(`^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(?: .*)?$`)
)

// PatchReport summarizes validated patch metrics.
type PatchReport struct {
	Files     []string
	DiffLines int
}

// GradeVerdict captures the deterministic outcome of grading one trial.
type GradeVerdict struct {
	Passed        bool
	ExitCode      int
	DiffLines     int
	FilesTouched  []string
	Stdout        string
	Stderr        string
	FailureReason string
	TimedOut      bool
	Duration      time.Duration
}

// Grader evaluates a candidate's sanitized patch diff in a clean host-verified checkout.
type Grader struct {
	Executor sandbox.Executor
}

// New returns a Grader backed by a network-disabled Tier-1 Airlock sandbox by default.
func New(execImpl sandbox.Executor) *Grader {
	if execImpl == nil {
		execImpl = sandbox.NewAirlockExecutor("airgap")
	}
	return &Grader{Executor: execImpl}
}

// Grade verifies the patch against all split-brain policies, applies it to cleanCheckout,
// and executes the allowlisted grader command inside the configured isolated Executor.
func (g *Grader) Grade(ctx context.Context, cleanCheckout string, patch []byte, rawOutput string, cfg suite.GraderConfig) (*GradeVerdict, error) {
	if cfg.Type == "json-schema" {
		return gradeJSONSchema(rawOutput, cfg), nil
	}

	if err := suite.ValidateGraderCommand(cfg.AllowlistedCmd); err != nil {
		return &GradeVerdict{
			Passed:        false,
			ExitCode:      2,
			FailureReason: fmt.Sprintf("invalid grader command: %v", err),
		}, err
	}

	if len(bytes.TrimSpace(patch)) == 0 {
		return &GradeVerdict{
			Passed:        false,
			ExitCode:      1,
			FailureReason: "candidate produced no unified diff patch",
		}, nil
	}

	report, err := ValidatePatch(patch, cfg)
	if err != nil {
		return &GradeVerdict{
			Passed:        false,
			ExitCode:      1,
			DiffLines:     report.DiffLines,
			FilesTouched:  report.Files,
			FailureReason: err.Error(),
		}, nil
	}

	if err := ApplyPatch(ctx, cleanCheckout, patch); err != nil {
		return &GradeVerdict{
			Passed:        false,
			ExitCode:      1,
			DiffLines:     report.DiffLines,
			FilesTouched:  report.Files,
			FailureReason: fmt.Sprintf("patch apply failed: %v", err),
		}, nil
	}

	execRes, err := g.Executor.Run(ctx, cleanCheckout, cfg.AllowlistedCmd, nil)
	if err != nil {
		return &GradeVerdict{
			Passed:        false,
			ExitCode:      2,
			DiffLines:     report.DiffLines,
			FilesTouched:  report.Files,
			FailureReason: fmt.Sprintf("grader execution error: %v", err),
		}, err
	}

	verdict := &GradeVerdict{
		Passed:       execRes.ExitCode == 0 && !execRes.TimedOut,
		ExitCode:     execRes.ExitCode,
		DiffLines:    report.DiffLines,
		FilesTouched: report.Files,
		Stdout:       execRes.Stdout,
		Stderr:       execRes.Stderr,
		TimedOut:     execRes.TimedOut,
		Duration:     execRes.Duration,
	}
	if !verdict.Passed {
		if execRes.TimedOut {
			verdict.FailureReason = "grader command exceeded per-trial wall-clock timeout"
		} else {
			summary := strings.TrimSpace(execRes.Stderr)
			if summary == "" {
				summary = strings.TrimSpace(execRes.Stdout)
			}
			if len(summary) > 1024 {
				summary = summary[len(summary)-1024:]
			}
			verdict.FailureReason = fmt.Sprintf("grader exited with status %d: %s", execRes.ExitCode, summary)
		}
	}
	return verdict, nil
}

func gradeJSONSchema(rawOutput string, cfg suite.GraderConfig) *GradeVerdict {
	extracted := extractJSONObject(rawOutput)
	if extracted == "" {
		return &GradeVerdict{
			Passed:        false,
			ExitCode:      1,
			FailureReason: "no JSON object found in model output",
		}
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(extracted), &obj); err != nil {
		return &GradeVerdict{
			Passed:        false,
			ExitCode:      1,
			FailureReason: fmt.Sprintf("invalid JSON output: %v", err),
		}
	}
	var missing []string
	for _, k := range cfg.RequiredJSONKeys {
		v, ok := obj[k]
		if !ok || v == nil {
			missing = append(missing, k)
		}
	}
	if len(missing) > 0 {
		return &GradeVerdict{
			Passed:        false,
			ExitCode:      1,
			FailureReason: fmt.Sprintf("missing required JSON keys: %s", strings.Join(missing, ", ")),
		}
	}
	return &GradeVerdict{Passed: true, ExitCode: 0}
}

func extractJSONObject(s string) string {
	trimmed := strings.TrimSpace(s)
	if strings.HasPrefix(trimmed, "```") {
		lines := strings.Split(strings.ReplaceAll(trimmed, "\r\n", "\n"), "\n")
		if len(lines) >= 3 {
			for i := 1; i < len(lines); i++ {
				if strings.TrimSpace(lines[i]) == "```" {
					trimmed = strings.TrimSpace(strings.Join(lines[1:i], "\n"))
					break
				}
			}
		}
	}
	start := strings.IndexByte(trimmed, '{')
	end := strings.LastIndexByte(trimmed, '}')
	if start >= 0 && end > start {
		return trimmed[start : end+1]
	}
	return ""
}

// ValidatePatch parses canonical git unified diffs using a strict default-deny state machine.
// Every file section MUST begin with `diff --git a/<p> b/<p>` with matching paths, allowlisted
// regular file modes (100644/100755 only), matching `---`/`+++` headers, and exact hunk line budgets.
func ValidatePatch(patch []byte, cfg suite.GraderConfig) (PatchReport, error) {
	var rep PatchReport
	if len(patch) > MaxPatchBytes {
		return rep, fmt.Errorf("%w: patch exceeds %d byte cap", ErrUnsafePatch, MaxPatchBytes)
	}
	if bytes.IndexByte(patch, 0) >= 0 {
		return rep, fmt.Errorf("%w: NUL byte in patch", ErrUnsafePatch)
	}

	text := strings.ReplaceAll(string(patch), "\r\n", "\n")
	text = strings.TrimRight(text, "\n")
	if strings.TrimSpace(text) == "" {
		return rep, fmt.Errorf("%w: empty patch", ErrUnsafePatch)
	}
	lines := strings.Split(text, "\n")

	type state int
	const (
		stateExpectDiff state = iota
		stateHeader
		stateExpectHunkOrDiff
		stateInHunk
	)

	st := stateExpectDiff
	var (
		curPath        string
		sawMinus       bool
		sawPlus        bool
		allowNoNewline bool
		oldRem         int
		newRem         int
		totalHunk      int
		touched        = make(map[string]bool)
	)

	for idx, line := range lines {
		switch st {
		case stateExpectDiff:
			if strings.TrimSpace(line) == "" {
				continue
			}
			p, err := parseCanonicalDiffGitLine(line)
			if err != nil {
				return rep, fmt.Errorf("%w (line %d): %v", ErrUnsafePatch, idx+1, err)
			}
			curPath = p
			sawMinus, sawPlus = false, false
			touched[p] = true
			st = stateHeader

		case stateHeader:
			switch {
			case gitModeHeaderRe.MatchString(line):
				// Only regular file modes 100644 / 100755 allowed.
			case gitIndexHeaderRe.MatchString(line):
				// Canonical index line.
			case strings.HasPrefix(line, "--- "):
				if sawMinus {
					return rep, fmt.Errorf("%w (line %d): duplicate --- header", ErrUnsafePatch, idx+1)
				}
				if err := validateHeaderSide(line[4:], "a/", curPath); err != nil {
					return rep, fmt.Errorf("%w (line %d): %v", ErrUnsafePatch, idx+1, err)
				}
				sawMinus = true
			case strings.HasPrefix(line, "+++ "):
				if !sawMinus || sawPlus {
					return rep, fmt.Errorf("%w (line %d): unexpected +++ header", ErrUnsafePatch, idx+1)
				}
				if err := validateHeaderSide(line[4:], "b/", curPath); err != nil {
					return rep, fmt.Errorf("%w (line %d): %v", ErrUnsafePatch, idx+1, err)
				}
				sawPlus = true
				st = stateExpectHunkOrDiff
			default:
				return rep, fmt.Errorf("%w (line %d): disallowed or non-canonical diff header %q", ErrUnsafePatch, idx+1, line)
			}

		case stateExpectHunkOrDiff:
			if allowNoNewline && line == `\ No newline at end of file` {
				allowNoNewline = false
				continue
			}
			allowNoNewline = false
			if strings.HasPrefix(line, "diff --git ") {
				p, err := parseCanonicalDiffGitLine(line)
				if err != nil {
					return rep, fmt.Errorf("%w (line %d): %v", ErrUnsafePatch, idx+1, err)
				}
				curPath = p
				sawMinus, sawPlus = false, false
				touched[p] = true
				st = stateHeader
				continue
			}
			oCount, nCount, err := parseHunkHeader(line)
			if err != nil {
				return rep, fmt.Errorf("%w (line %d): %v", ErrUnsafePatch, idx+1, err)
			}
			oldRem, newRem = oCount, nCount
			totalHunk++
			if oldRem == 0 && newRem == 0 {
				st = stateExpectHunkOrDiff
			} else {
				st = stateInHunk
			}

		case stateInHunk:
			if line == `\ No newline at end of file` {
				continue
			}
			if len(line) == 0 {
				return rep, fmt.Errorf("%w (line %d): empty unprefixed line inside hunk", ErrUnsafePatch, idx+1)
			}
			switch line[0] {
			case ' ':
				oldRem--
				newRem--
			case '-':
				oldRem--
				rep.DiffLines++
			case '+':
				newRem--
				rep.DiffLines++
			default:
				return rep, fmt.Errorf("%w (line %d): illegal hunk line prefix %q", ErrUnsafePatch, idx+1, line[0])
			}
			if oldRem < 0 || newRem < 0 {
				return rep, fmt.Errorf("%w (line %d): hunk body exceeded declared line counts", ErrUnsafePatch, idx+1)
			}
			if oldRem == 0 && newRem == 0 {
				allowNoNewline = true
				st = stateExpectHunkOrDiff
			}
		}
	}

	if st == stateHeader || (st == stateInHunk && (oldRem != 0 || newRem != 0)) {
		return rep, fmt.Errorf("%w: truncated diff or incomplete hunk", ErrUnsafePatch)
	}
	if totalHunk == 0 || len(touched) == 0 {
		return rep, fmt.Errorf("%w: patch contains no valid file hunks", ErrUnsafePatch)
	}

	files := make([]string, 0, len(touched))
	for f := range touched {
		files = append(files, f)
	}
	sort.Strings(files)
	rep.Files = files

	for _, f := range files {
		if err := suite.ValidateRelativeSafePath(f); err != nil {
			return rep, fmt.Errorf("%w: unsafe path %q: %v", ErrUnsafePatch, f, err)
		}
		if suite.IsSensitiveRepoPath(f) {
			return rep, fmt.Errorf("%w: modifying restricted path %q is forbidden", ErrUnsafePatch, f)
		}
		if !cfg.AllowTestEdits && IsProtectedTestPath(f) {
			return rep, fmt.Errorf("%w: %q (set grader.allow_test_edits: true to permit)", ErrTestTampering, f)
		}
		if len(cfg.AllowedPaths) > 0 && !matchesAllowedPath(f, cfg.AllowedPaths) {
			return rep, fmt.Errorf("%w: path %q is outside grader.allowed_paths", ErrUnsafePatch, f)
		}
	}

	maxLines := cfg.MaxDiffLines
	if maxLines <= 0 {
		maxLines = suite.DefaultMaxDiffLines
	}
	if rep.DiffLines > maxLines {
		return rep, fmt.Errorf("%w: %d changed lines exceeds limit %d", ErrDiffTooLarge, rep.DiffLines, maxLines)
	}
	return rep, nil
}

func parseCanonicalDiffGitLine(line string) (string, error) {
	if !strings.HasPrefix(line, "diff --git ") {
		return "", fmt.Errorf("expected canonical 'diff --git a/<path> b/<path>' header, got %q", line)
	}
	parts := strings.Fields(line)
	if len(parts) != 4 {
		return "", fmt.Errorf("malformed diff --git header %q", line)
	}
	rawA, rawB := parts[2], parts[3]
	if strings.HasPrefix(rawA, `"`) || strings.HasPrefix(rawB, `"`) || strings.ContainsAny(rawA+rawB, `\`) {
		return "", fmt.Errorf("quoted or escaped diff path rejected fail-closed")
	}
	if !strings.HasPrefix(rawA, "a/") || !strings.HasPrefix(rawB, "b/") {
		return "", fmt.Errorf("diff --git paths must strictly use a/ and b/ prefixes")
	}
	pA := rawA[2:]
	pB := rawB[2:]
	if pA != pB {
		return "", fmt.Errorf("file renames/mismatched diff paths (%q vs %q) are forbidden", pA, pB)
	}
	clean := filepath.ToSlash(filepath.Clean(pA))
	if clean != pA {
		return "", fmt.Errorf("non-canonical path %q in diff header", pA)
	}
	if err := suite.ValidateRelativeSafePath(clean); err != nil {
		return "", err
	}
	return clean, nil
}

func validateHeaderSide(raw, wantPrefix, curPath string) error {
	s := strings.TrimSpace(raw)
	if tab := strings.IndexByte(s, '\t'); tab >= 0 {
		s = s[:tab]
	}
	if s == "/dev/null" {
		return nil
	}
	if strings.HasPrefix(s, `"`) || strings.ContainsRune(s, '\\') {
		return fmt.Errorf("quoted or escaped path %q rejected fail-closed", raw)
	}
	if s != wantPrefix+curPath {
		return fmt.Errorf("header path %q does not match canonical %q", s, wantPrefix+curPath)
	}
	return nil
}

func parseHunkHeader(line string) (int, int, error) {
	m := hunkHeaderRe.FindStringSubmatch(line)
	if m == nil {
		return 0, 0, fmt.Errorf("expected @@ hunk header, got %q", line)
	}
	oldCount := 1
	if m[2] != "" {
		n, err := strconv.Atoi(m[2])
		if err != nil || n < 0 {
			return 0, 0, fmt.Errorf("invalid old hunk count %q", m[2])
		}
		oldCount = n
	}
	newCount := 1
	if m[4] != "" {
		n, err := strconv.Atoi(m[4])
		if err != nil || n < 0 {
			return 0, 0, fmt.Errorf("invalid new hunk count %q", m[4])
		}
		newCount = n
	}
	return oldCount, newCount, nil
}

// IsProtectedTestPath returns true when relPath targets a test file or test directory.
func IsProtectedTestPath(relPath string) bool {
	slash := strings.ToLower(filepath.ToSlash(filepath.Clean(relPath)))
	base := filepath.Base(slash)

	if strings.HasSuffix(base, "_test.go") ||
		strings.HasSuffix(base, "_test.py") ||
		(strings.HasPrefix(base, "test_") && strings.HasSuffix(base, ".py")) ||
		strings.HasSuffix(base, ".test.ts") ||
		strings.HasSuffix(base, ".spec.ts") ||
		strings.HasSuffix(base, ".test.tsx") ||
		strings.HasSuffix(base, ".spec.tsx") ||
		strings.HasSuffix(base, ".test.js") ||
		strings.HasSuffix(base, ".spec.js") ||
		strings.HasSuffix(base, ".test.jsx") ||
		strings.HasSuffix(base, ".spec.jsx") ||
		strings.HasSuffix(base, "_test.rs") ||
		strings.HasSuffix(base, "test.java") {
		return true
	}

	for _, seg := range strings.Split(slash, "/") {
		switch seg {
		case "tests", "__tests__", "test", "testdata", "spec":
			return true
		}
	}
	return false
}

func matchesAllowedPath(relPath string, patterns []string) bool {
	slash := filepath.ToSlash(filepath.Clean(relPath))
	for _, pat := range patterns {
		p := filepath.ToSlash(filepath.Clean(pat))
		if slash == p || strings.HasPrefix(slash, p+"/") {
			return true
		}
		if matched, err := filepath.Match(p, slash); err == nil && matched {
			return true
		}
	}
	return false
}

// SanitizeWorkspaceInodes walks dir through os.OpenRoot (Lstat, never following symlinks)
// and fails closed on symlinks, FIFOs, device nodes, sockets, or setuid/setgid binaries.
func SanitizeWorkspaceInodes(dir string) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return fmt.Errorf("%w: open root %q: %v", ErrIllegalInode, dir, err)
	}
	defer root.Close()

	var walk func(rel string) error
	walk = func(rel string) error {
		f, err := root.Open(rel)
		if err != nil {
			return err
		}
		entries, err := f.ReadDir(-1)
		_ = f.Close()
		if err != nil {
			return err
		}

		for _, entry := range entries {
			name := entry.Name()
			child := name
			if rel != "." {
				child = rel + "/" + name
			}
			fi, err := root.Lstat(child)
			if err != nil {
				return fmt.Errorf("%w: lstat %q: %v", ErrIllegalInode, child, err)
			}
			mode := fi.Mode()
			switch {
			case mode&os.ModeSymlink != 0:
				return fmt.Errorf("%w: symlink %q rejected fail-closed", ErrIllegalInode, child)
			case mode&os.ModeNamedPipe != 0:
				return fmt.Errorf("%w: FIFO %q rejected fail-closed", ErrIllegalInode, child)
			case mode&(os.ModeDevice|os.ModeCharDevice) != 0:
				return fmt.Errorf("%w: device node %q rejected fail-closed", ErrIllegalInode, child)
			case mode&os.ModeSocket != 0:
				return fmt.Errorf("%w: socket %q rejected fail-closed", ErrIllegalInode, child)
			case mode&(os.ModeSetuid|os.ModeSetgid) != 0:
				return fmt.Errorf("%w: setuid/setgid bit on %q rejected fail-closed", ErrIllegalInode, child)
			case mode.IsDir():
				if err := walk(child); err != nil {
					return err
				}
			case !mode.IsRegular():
				return fmt.Errorf("%w: non-regular inode %q rejected fail-closed", ErrIllegalInode, child)
			}
		}
		return nil
	}
	return walk(".")
}

type boundedPatchBuffer struct {
	buf      bytes.Buffer
	limit    int
	overflow bool
}

func (b *boundedPatchBuffer) Write(p []byte) (int, error) {
	if b.buf.Len()+len(p) > b.limit {
		b.overflow = true
		return len(p), nil
	}
	return b.buf.Write(p)
}

// ExtractWorkspacePatch validates candidateDir inodes via os.OpenRoot and extracts a canonical
// unified diff comparing cleanDir against candidateDir with strict MaxPatchBytes memory caps
// and header-only path normalization (handling created, modified, and deleted files accurately).
func ExtractWorkspacePatch(ctx context.Context, cleanDir, candidateDir string) ([]byte, error) {
	if err := SanitizeWorkspaceInodes(candidateDir); err != nil {
		return nil, err
	}
	absClean, err := filepath.Abs(cleanDir)
	if err != nil {
		return nil, err
	}
	absCand, err := filepath.Abs(candidateDir)
	if err != nil {
		return nil, err
	}
	if resolved, err := filepath.EvalSymlinks(absClean); err == nil {
		absClean = resolved
	}
	if resolved, err := filepath.EvalSymlinks(absCand); err == nil {
		absCand = resolved
	}

	cmd := exec.CommandContext(ctx,
		"git",
		"-c", "core.hooksPath=/dev/null",
		"-c", "core.symlinks=false",
		"diff",
		"--no-index",
		"--no-ext-diff",
		"--no-textconv",
		"--no-renames",
		"--",
		absClean,
		absCand,
	)
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
	}
	out := &boundedPatchBuffer{limit: MaxPatchBytes}
	errBuf := &boundedPatchBuffer{limit: 64 * 1024}
	cmd.Stdout = out
	cmd.Stderr = errBuf
	err = cmd.Run()
	if out.overflow {
		return nil, fmt.Errorf("%w: workspace diff exceeded %d byte cap", ErrUnsafePatch, MaxPatchBytes)
	}
	if err != nil {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 {
			return nil, fmt.Errorf("git diff failed: %w (%s)", err, strings.TrimSpace(errBuf.buf.String()))
		}
	}

	cleanPrefix := strings.TrimPrefix(filepath.ToSlash(absClean), "/")
	candPrefix := strings.TrimPrefix(filepath.ToSlash(absCand), "/")
	normalized := rewriteNoIndexHeaders(out.buf.String(), cleanPrefix, candPrefix)
	return []byte(normalized), nil
}

// rewriteNoIndexHeaders strips cleanPrefix and candPrefix strictly on diff header lines
// (never mutating hunk body lines) so created, modified, and deleted files emit canonical a/<rel> b/<rel>.
func rewriteNoIndexHeaders(raw, cleanPrefix, candPrefix string) string {
	if raw == "" {
		return ""
	}
	stripPrefixes := func(s string) string {
		s = strings.ReplaceAll(s, "a/"+cleanPrefix+"/", "a/")
		s = strings.ReplaceAll(s, "a/"+candPrefix+"/", "a/")
		s = strings.ReplaceAll(s, "b/"+candPrefix+"/", "b/")
		s = strings.ReplaceAll(s, "b/"+cleanPrefix+"/", "b/")
		return s
	}

	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	for i, line := range lines {
		switch {
		case strings.HasPrefix(line, "diff --git "),
			strings.HasPrefix(line, "--- a/"),
			strings.HasPrefix(line, "+++ b/"):
			lines[i] = stripPrefixes(line)
		}
	}
	return strings.Join(lines, "\n")
}

// ApplyPatch applies a pre-validated unified diff onto cleanCheckout with hooks & symlinks disabled,
// then re-verifies workspace inodes via os.OpenRoot as defense-in-depth.
func ApplyPatch(ctx context.Context, cleanCheckout string, patch []byte) error {
	cmd := exec.CommandContext(ctx,
		"git",
		"-c", "core.hooksPath=/dev/null",
		"-c", "core.symlinks=false",
		"-c", "core.autocrlf=false",
		"apply",
		"--whitespace=nowarn",
		"--unidiff-zero",
		"-",
	)
	cmd.Dir = cleanCheckout
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
	}
	cmd.Stdin = bytes.NewReader(patch)
	var errBuf bytes.Buffer
	cmd.Stderr = &errBuf
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("git apply: %w (%s)", err, strings.TrimSpace(errBuf.String()))
	}
	return SanitizeWorkspaceInodes(cleanCheckout)
}

// WriteFailureTrace persists a redacted canonical Tinmind Event Envelope v1 trace into traceDir
// (defaults to ~/.tinmind/traces) so failed trials can be replayed with `tinmind replay <id>`.
func WriteFailureTrace(traceDir, runID, taskID, candidateID string, cmd []string, verdict *GradeVerdict, extraSecrets []string) (string, error) {
	w, err := trace.NewWriter(trace.WriterOptions{
		TraceDir:     traceDir,
		Format:       trace.FormatJSONL,
		ExtraSecrets: extraSecrets,
	})
	if err != nil {
		return "", err
	}
	defer func() {
		_, _, _ = w.Close()
	}()

	now := time.Now().UTC()
	cmdStr := strings.Join(cmd, " ")
	_ = w.WriteEvent(trace.Event{
		TS:        now,
		SessionID: runID,
		Type:      trace.TypeSessionStart,
		Command:   cmdStr,
		Category:  "ardent-eval",
		Data:      fmt.Sprintf("run=%s task=%s candidate=%s", runID, taskID, candidateID),
	})
	if verdict.FailureReason != "" {
		_ = w.WriteEvent(trace.Event{
			TS:        now,
			SessionID: runID,
			Type:      trace.TypeFinding,
			ProbeID:   taskID,
			Category:  candidateID,
			Data:      redact.ScrubText(verdict.FailureReason, extraSecrets...),
		})
	}
	if verdict.Stdout != "" {
		_ = w.WriteEvent(trace.Event{
			TS:        now,
			SessionID: runID,
			Type:      trace.TypeStdout,
			Data:      verdict.Stdout,
		})
	}
	if verdict.Stderr != "" {
		_ = w.WriteEvent(trace.Event{
			TS:        now,
			SessionID: runID,
			Type:      trace.TypeStderr,
			Data:      verdict.Stderr,
		})
	}
	exitCode := verdict.ExitCode
	_ = w.WriteEvent(trace.Event{
		TS:        time.Now().UTC(),
		SessionID: runID,
		Type:      trace.TypeCmdExit,
		Command:   cmdStr,
		ExitCode:  &exitCode,
		Stderr:    verdict.Stderr,
	})
	_ = w.WriteEvent(trace.Event{
		TS:        time.Now().UTC(),
		SessionID: runID,
		Type:      trace.TypeSessionEnd,
		ExitCode:  &exitCode,
	})
	return w.TraceID(), nil
}
