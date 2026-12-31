package grader

import (
	"bytes"
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/bonjoski/ardent/internal/suite"
)

var (
	// Canonical strict allowlists for git diff file headers.
	gitModeHeaderRe  = regexp.MustCompile(`^(?:new file mode|deleted file mode|old mode|new mode) (100644|100755)$`)
	gitIndexHeaderRe = regexp.MustCompile(`^index [0-9a-fA-F]{4,64}\.\.[0-9a-fA-F]{4,64}(?: (100644|100755))?$`)
	hunkHeaderRe     = regexp.MustCompile(`^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(?: .*)?$`)
)

type patchParseState int

const (
	stateExpectDiff patchParseState = iota
	stateHeader
	stateExpectHunkOrDiff
	stateInHunk
)

type patchParser struct {
	st             patchParseState
	curPath        string
	sawMinus       bool
	sawPlus        bool
	allowNoNewline bool
	oldRem         int
	newRem         int
	totalHunk      int
	diffLines      int
	touched        map[string]bool
}

func (p *patchParser) step(lineNum int, line string) error {
	switch p.st {
	case stateExpectDiff:
		if strings.TrimSpace(line) == "" {
			return nil
		}
		return p.beginFileSection(lineNum, line)
	case stateHeader:
		return p.stepHeader(lineNum, line)
	case stateExpectHunkOrDiff:
		if p.allowNoNewline && line == `\ No newline at end of file` {
			p.allowNoNewline = false
			return nil
		}
		p.allowNoNewline = false
		if strings.HasPrefix(line, "diff --git ") {
			return p.beginFileSection(lineNum, line)
		}
		oCount, nCount, err := parseHunkHeader(line)
		if err != nil {
			return fmt.Errorf("%w (line %d): %w", ErrUnsafePatch, lineNum, err)
		}
		p.oldRem, p.newRem = oCount, nCount
		p.totalHunk++
		if p.oldRem == 0 && p.newRem == 0 {
			p.st = stateExpectHunkOrDiff
		} else {
			p.st = stateInHunk
		}
		return nil
	case stateInHunk:
		return p.stepHunkLine(lineNum, line)
	}
	return nil
}

func (p *patchParser) beginFileSection(lineNum int, line string) error {
	path, err := parseCanonicalDiffGitLine(line)
	if err != nil {
		return fmt.Errorf("%w (line %d): %w", ErrUnsafePatch, lineNum, err)
	}
	p.curPath = path
	p.sawMinus, p.sawPlus = false, false
	p.touched[path] = true
	p.st = stateHeader
	return nil
}

func (p *patchParser) stepHeader(lineNum int, line string) error {
	switch {
	case gitModeHeaderRe.MatchString(line):
		// Only regular file modes 100644 / 100755 allowed.
	case gitIndexHeaderRe.MatchString(line):
		// Canonical index line.
	case strings.HasPrefix(line, "--- "):
		if p.sawMinus {
			return fmt.Errorf("%w (line %d): duplicate --- header", ErrUnsafePatch, lineNum)
		}
		if err := validateHeaderSide(line[4:], "a/", p.curPath); err != nil {
			return fmt.Errorf("%w (line %d): %w", ErrUnsafePatch, lineNum, err)
		}
		p.sawMinus = true
	case strings.HasPrefix(line, "+++ "):
		if !p.sawMinus || p.sawPlus {
			return fmt.Errorf("%w (line %d): unexpected +++ header", ErrUnsafePatch, lineNum)
		}
		if err := validateHeaderSide(line[4:], "b/", p.curPath); err != nil {
			return fmt.Errorf("%w (line %d): %w", ErrUnsafePatch, lineNum, err)
		}
		p.sawPlus = true
		p.st = stateExpectHunkOrDiff
	default:
		return fmt.Errorf("%w (line %d): disallowed or non-canonical diff header %q", ErrUnsafePatch, lineNum, line)
	}
	return nil
}

func (p *patchParser) stepHunkLine(lineNum int, line string) error {
	if line == `\ No newline at end of file` {
		return nil
	}
	if len(line) == 0 {
		return fmt.Errorf("%w (line %d): empty unprefixed line inside hunk", ErrUnsafePatch, lineNum)
	}
	switch line[0] {
	case ' ':
		p.oldRem--
		p.newRem--
	case '-':
		p.oldRem--
		p.diffLines++
	case '+':
		p.newRem--
		p.diffLines++
	default:
		return fmt.Errorf("%w (line %d): illegal hunk line prefix %q", ErrUnsafePatch, lineNum, line[0])
	}
	if p.oldRem < 0 || p.newRem < 0 {
		return fmt.Errorf("%w (line %d): hunk body exceeded declared line counts", ErrUnsafePatch, lineNum)
	}
	if p.oldRem == 0 && p.newRem == 0 {
		p.allowNoNewline = true
		p.st = stateExpectHunkOrDiff
	}
	return nil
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

	p := &patchParser{st: stateExpectDiff, touched: make(map[string]bool)}
	for idx, line := range strings.Split(text, "\n") {
		if err := p.step(idx+1, line); err != nil {
			rep.DiffLines = p.diffLines
			return rep, err
		}
	}
	rep.DiffLines = p.diffLines

	if p.st == stateHeader || (p.st == stateInHunk && (p.oldRem != 0 || p.newRem != 0)) {
		return rep, fmt.Errorf("%w: truncated diff or incomplete hunk", ErrUnsafePatch)
	}
	if p.totalHunk == 0 || len(p.touched) == 0 {
		return rep, fmt.Errorf("%w: patch contains no valid file hunks", ErrUnsafePatch)
	}

	files := make([]string, 0, len(p.touched))
	for f := range p.touched {
		files = append(files, f)
	}
	sort.Strings(files)
	rep.Files = files

	for _, f := range files {
		if err := validateTouchedPath(f, cfg); err != nil {
			return rep, err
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

func validateTouchedPath(f string, cfg suite.GraderConfig) error {
	if err := suite.ValidateRelativeSafePath(f); err != nil {
		return fmt.Errorf("%w: unsafe path %q: %w", ErrUnsafePatch, f, err)
	}
	if suite.IsSensitiveRepoPath(f) {
		return fmt.Errorf("%w: modifying restricted path %q is forbidden", ErrUnsafePatch, f)
	}
	if !cfg.AllowTestEdits && IsProtectedTestPath(f) {
		return fmt.Errorf("%w: %q (set grader.allow_test_edits: true to permit)", ErrTestTampering, f)
	}
	if len(cfg.AllowedPaths) > 0 && !matchesAllowedPath(f, cfg.AllowedPaths) {
		return fmt.Errorf("%w: path %q is outside grader.allowed_paths", ErrUnsafePatch, f)
	}
	return nil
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
