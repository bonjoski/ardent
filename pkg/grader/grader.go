package grader

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/bonjoski/ardent/pkg/sandbox"
	"github.com/bonjoski/ardent/pkg/suite"
	"github.com/bonjoski/tinmind/pkg/redact"
	"github.com/bonjoski/tinmind/pkg/trace"
)

const (
	// MaxPatchBytes caps raw unified diff size at 2 MiB.
	MaxPatchBytes = 2 * 1024 * 1024
	// MaxJSONOutputBytes caps raw JSON-schema model output parsed by the grader (4 MiB).
	MaxJSONOutputBytes = 4 * 1024 * 1024
	// MaxJSONAssertionErrorBytes caps deterministic json_assertions failure summaries.
	MaxJSONAssertionErrorBytes = 512
	maxJSONValuePreviewBytes   = 120
	maxJSONNestingDepth        = 64
	maxJSONNumberLiteralBytes  = 128
	maxJSONNumberAbsExp        = 324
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
		return gradeJSONSchema(rawOutput, cfg)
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

func gradeJSONSchema(rawOutput string, cfg suite.GraderConfig) (*GradeVerdict, error) {
	if len(rawOutput) > MaxJSONOutputBytes {
		return &GradeVerdict{
			Passed:        false,
			ExitCode:      1,
			FailureReason: fmt.Sprintf("JSON output exceeds %d byte cap", MaxJSONOutputBytes),
		}, nil
	}
	if len(cfg.JSONAssertions) > 0 {
		if err := suite.ValidateJSONAssertions(cfg.JSONAssertions); err != nil {
			return &GradeVerdict{
				Passed:        false,
				ExitCode:      2,
				FailureReason: truncateUTF8(fmt.Sprintf("invalid json_assertions config: %v", err), MaxJSONAssertionErrorBytes),
			}, err
		}
	}
	extracted, extErr := extractJSONObject(rawOutput)
	if extErr != nil {
		return &GradeVerdict{
			Passed:        false,
			ExitCode:      1,
			FailureReason: truncateUTF8(extErr.Error(), MaxJSONAssertionErrorBytes),
		}, nil
	}
	obj, err := decodeStrictJSONObject(extracted)
	if err != nil {
		return &GradeVerdict{
			Passed:        false,
			ExitCode:      1,
			FailureReason: truncateUTF8(fmt.Sprintf("invalid JSON output: %v", err), MaxJSONAssertionErrorBytes),
		}, nil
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
			FailureReason: truncateUTF8(fmt.Sprintf("missing required JSON keys: %s", strings.Join(missing, ", ")), MaxJSONAssertionErrorBytes),
		}, nil
	}
	if len(cfg.JSONAssertions) > 0 {
		if reason := evaluateJSONAssertions(obj, cfg.JSONAssertions); reason != "" {
			return &GradeVerdict{
				Passed:        false,
				ExitCode:      1,
				FailureReason: reason,
			}, nil
		}
	}
	return &GradeVerdict{Passed: true, ExitCode: 0}, nil
}

func decodeStrictJSONObject(raw string) (map[string]any, error) {
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return nil, errors.New("expected top-level JSON object")
	}
	obj, err := readStrictJSONObject(dec, 1)
	if err != nil {
		return nil, err
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, errors.New("unexpected trailing data after JSON object")
	}
	return obj, nil
}

func readStrictJSONValue(dec *json.Decoder, depth int) (any, error) {
	if depth > maxJSONNestingDepth {
		return nil, fmt.Errorf("JSON nesting exceeds depth %d", maxJSONNestingDepth)
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if d, ok := tok.(json.Delim); ok {
		switch d {
		case '{':
			return readStrictJSONObject(dec, depth)
		case '[':
			return readStrictJSONArray(dec, depth)
		default:
			return nil, fmt.Errorf("unexpected delimiter %q", d)
		}
	}
	return tok, nil
}

func readStrictJSONObject(dec *json.Decoder, depth int) (map[string]any, error) {
	if depth > maxJSONNestingDepth {
		return nil, fmt.Errorf("JSON nesting exceeds depth %d", maxJSONNestingDepth)
	}
	obj := make(map[string]any)
	for dec.More() {
		kTok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, ok := kTok.(string)
		if !ok {
			return nil, errors.New("expected string object key")
		}
		if _, dup := obj[key]; dup {
			return nil, fmt.Errorf("duplicate JSON object key %s", previewJSONValue(key))
		}
		val, err := readStrictJSONValue(dec, depth+1)
		if err != nil {
			return nil, err
		}
		obj[key] = val
	}
	endTok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if d, ok := endTok.(json.Delim); !ok || d != '}' {
		return nil, errors.New("expected closing '}'")
	}
	return obj, nil
}

func readStrictJSONArray(dec *json.Decoder, depth int) ([]any, error) {
	if depth > maxJSONNestingDepth {
		return nil, fmt.Errorf("JSON nesting exceeds depth %d", maxJSONNestingDepth)
	}
	arr := make([]any, 0)
	for dec.More() {
		val, err := readStrictJSONValue(dec, depth+1)
		if err != nil {
			return nil, err
		}
		arr = append(arr, val)
	}
	endTok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if d, ok := endTok.(json.Delim); !ok || d != ']' {
		return nil, errors.New("expected closing ']'")
	}
	return arr, nil
}

func evaluateJSONAssertions(obj map[string]any, assertions []suite.JSONAssertion) string {
	targetByPath := make(map[string]string)
	for i, a := range assertions {
		val, err := resolveJSONPath(obj, a.Path)
		if err != nil {
			return formatJSONAssertionFailure(i, a.Path, err.Error())
		}
		if val == nil {
			return formatJSONAssertionFailure(i, a.Path, "value is null")
		}
		if a.Type != "" {
			gotType := jsonTypeName(val)
			if gotType != a.Type {
				return formatJSONAssertionFailure(i, a.Path, fmt.Sprintf("expected type %s, got %s", a.Type, gotType))
			}
		}
		if a.Equals != nil && !jsonValuesEqual(val, a.Equals, a.CaseInsensitive) {
			return formatJSONAssertionFailure(i, a.Path, fmt.Sprintf("expected equals %s, got %s", previewJSONValue(a.Equals), previewJSONValue(val)))
		}
		if len(a.In) > 0 {
			matched := false
			for _, item := range a.In {
				if jsonValuesEqual(val, item, a.CaseInsensitive) {
					matched = true
					break
				}
			}
			if !matched {
				return formatJSONAssertionFailure(i, a.Path, fmt.Sprintf("value %s not in allowed set %s", previewJSONValue(val), previewJSONValue(a.In)))
			}
		}
		if a.Contains != "" || a.NotContains != "" || a.Regex != "" {
			target, cached := targetByPath[a.Path]
			if !cached {
				var tErr error
				target, tErr = assertionTargetString(val)
				if tErr != nil {
					return formatJSONAssertionFailure(i, a.Path, fmt.Sprintf("serialize value: %v", tErr))
				}
				targetByPath[a.Path] = target
			}
			if a.Contains != "" {
				ok, mErr := matchContains(target, a.Contains, a.CaseInsensitive)
				if mErr != nil {
					return formatJSONAssertionFailure(i, a.Path, fmt.Sprintf("invalid contains match: %v", mErr))
				}
				if !ok {
					return formatJSONAssertionFailure(i, a.Path, fmt.Sprintf("expected value to contain %s", previewJSONValue(a.Contains)))
				}
			}
			if a.NotContains != "" {
				ok, mErr := matchContains(target, a.NotContains, a.CaseInsensitive)
				if mErr != nil {
					return formatJSONAssertionFailure(i, a.Path, fmt.Sprintf("invalid not_contains match: %v", mErr))
				}
				if ok {
					return formatJSONAssertionFailure(i, a.Path, fmt.Sprintf("expected value not to contain %s", previewJSONValue(a.NotContains)))
				}
			}
			if a.Regex != "" {
				pat := a.Regex
				if a.CaseInsensitive {
					pat = "(?i)" + pat
				}
				re, err := regexp.Compile(pat)
				if err != nil {
					return formatJSONAssertionFailure(i, a.Path, fmt.Sprintf("invalid regex: %v", err))
				}
				if !re.MatchString(target) {
					return formatJSONAssertionFailure(i, a.Path, fmt.Sprintf("value %s did not match regex %s", previewJSONValue(target), previewJSONValue(a.Regex)))
				}
			}
		}
		if a.MinLen != nil || a.MaxLen != nil {
			n, ok := jsonValueLen(val)
			if !ok {
				return formatJSONAssertionFailure(i, a.Path, fmt.Sprintf("min_len/max_len requires string or array, got %s", jsonTypeName(val)))
			}
			if a.MinLen != nil && n < *a.MinLen {
				return formatJSONAssertionFailure(i, a.Path, fmt.Sprintf("length %d is less than min_len %d", n, *a.MinLen))
			}
			if a.MaxLen != nil && n > *a.MaxLen {
				return formatJSONAssertionFailure(i, a.Path, fmt.Sprintf("length %d exceeds max_len %d", n, *a.MaxLen))
			}
		}
	}
	return ""
}

func matchContains(target, needle string, caseInsensitive bool) (bool, error) {
	if !caseInsensitive {
		return strings.Contains(target, needle), nil
	}
	// Use RE2 (?i) with QuoteMeta so contains/not_contains shares Unicode simple-fold semantics with EqualFold and regex.
	re, err := regexp.Compile("(?i)" + regexp.QuoteMeta(needle))
	if err != nil {
		return false, err
	}
	return re.MatchString(target), nil
}

func resolveJSONPath(root map[string]any, path string) (any, error) {
	var cur any = root
	for _, seg := range strings.Split(path, ".") {
		switch node := cur.(type) {
		case map[string]any:
			next, ok := node[seg]
			if !ok {
				return nil, fmt.Errorf("missing key %q", seg)
			}
			cur = next
		case []any:
			idx, err := strconv.Atoi(seg)
			if err != nil || idx < 0 || strconv.Itoa(idx) != seg || idx >= len(node) {
				return nil, fmt.Errorf("array index %q invalid or out of bounds (len=%d)", seg, len(node))
			}
			cur = node[idx]
		default:
			return nil, fmt.Errorf("cannot traverse %s at segment %q", jsonTypeName(cur), seg)
		}
	}
	return cur, nil
}

func jsonTypeName(v any) string {
	switch x := v.(type) {
	case nil:
		return "null"
	case string:
		return "string"
	case bool:
		return "boolean"
	case json.Number:
		if _, ok := parseBoundedRat(x.String()); !ok {
			return "invalid-number"
		}
		return "number"
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) {
			return "invalid-number"
		}
		return "number"
	case int, int64, uint64:
		return "number"
	case []any:
		return "array"
	case map[string]any:
		return "object"
	default:
		return fmt.Sprintf("%T", v)
	}
}

func jsonValueLen(v any) (int, bool) {
	switch x := v.(type) {
	case string:
		return utf8.RuneCountInString(x), true
	case []any:
		return len(x), true
	default:
		return 0, false
	}
}

func assertionTargetString(v any) (string, error) {
	if s, ok := v.(string); ok {
		return s, nil
	}
	b, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func parseBoundedRat(s string) (*big.Rat, bool) {
	if s == "" || len(s) > maxJSONNumberLiteralBytes {
		return nil, false
	}
	if expIdx := strings.IndexAny(s, "eE"); expIdx >= 0 {
		expVal, err := strconv.Atoi(s[expIdx+1:])
		if err != nil || expVal > 308 || expVal < -maxJSONNumberAbsExp {
			return nil, false
		}
	}
	if f, err := strconv.ParseFloat(s, 64); err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
		return nil, false
	}
	r, ok := new(big.Rat).SetString(s)
	return r, ok
}

func toBoundedRat(v any) (*big.Rat, bool) {
	switch n := v.(type) {
	case int:
		return new(big.Rat).SetInt64(int64(n)), true
	case int64:
		return new(big.Rat).SetInt64(n), true
	case uint64:
		return new(big.Rat).SetUint64(n), true
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) {
			return nil, false
		}
		// Format via shortest decimal round-trip so YAML 0.1 matches JSON 0.1 (1/10, not binary float64 rational).
		return parseBoundedRat(strconv.FormatFloat(n, 'g', -1, 64))
	case json.Number:
		return parseBoundedRat(n.String())
	default:
		return nil, false
	}
}

func jsonNumbersEqual(a, b any) bool {
	ra, okA := toBoundedRat(a)
	rb, okB := toBoundedRat(b)
	return okA && okB && ra.Cmp(rb) == 0
}

func jsonValuesEqual(got, want any, caseInsensitive bool) bool {
	if got == nil || want == nil {
		return got == nil && want == nil
	}
	switch w := want.(type) {
	case string:
		g, ok := got.(string)
		if !ok {
			return false
		}
		if caseInsensitive {
			return strings.EqualFold(g, w)
		}
		return g == w
	case bool:
		g, ok := got.(bool)
		return ok && g == w
	case json.Number, int, int64, uint64, float64:
		return jsonNumbersEqual(got, w)
	case []any:
		g, ok := got.([]any)
		if !ok || len(g) != len(w) {
			return false
		}
		for i := range w {
			if !jsonValuesEqual(g[i], w[i], caseInsensitive) {
				return false
			}
		}
		return true
	case map[string]any:
		g, ok := got.(map[string]any)
		if !ok || len(g) != len(w) {
			return false
		}
		for k, wv := range w {
			gv, exists := g[k]
			if !exists || !jsonValuesEqual(gv, wv, caseInsensitive) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func formatJSONAssertionFailure(idx int, path, detail string) string {
	return truncateUTF8(fmt.Sprintf("json_assertions[%d] (%s): %s", idx, path, detail), MaxJSONAssertionErrorBytes)
}

func isForbiddenControlOrBidi(r rune) bool {
	if unicode.IsControl(r) {
		return true
	}
	switch r {
	case 0x061C, 0x200E, 0x200F, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069:
		return true
	}
	return false
}

func previewJSONValue(v any) string {
	if s, ok := v.(string); ok {
		v = truncateUTF8(s, maxJSONValuePreviewBytes*2)
	}
	raw, err := json.Marshal(v)
	var s string
	if err != nil {
		s = fmt.Sprintf("%v", v)
	} else {
		s = string(raw)
	}
	var b strings.Builder
	maxOut := maxJSONValuePreviewBytes
	if len(s) < maxOut {
		maxOut = len(s)
	}
	b.Grow(maxOut)
	for _, r := range s {
		if isForbiddenControlOrBidi(r) {
			if b.Len()+1 > maxJSONValuePreviewBytes {
				break
			}
			b.WriteByte(' ')
			continue
		}
		rw := utf8.RuneLen(r)
		if rw < 0 {
			rw = 1
		}
		if b.Len()+rw > maxJSONValuePreviewBytes {
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}

func truncateUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

func extractJSONObject(s string) (string, error) {
	trimmed := strings.TrimSpace(s)
	if strings.HasPrefix(trimmed, "```") {
		lines := strings.Split(strings.ReplaceAll(trimmed, "\r\n", "\n"), "\n")
		closeIdx := -1
		for i := 1; i < len(lines); i++ {
			if strings.TrimSpace(lines[i]) == "```" {
				closeIdx = i
				break
			}
		}
		if closeIdx < 0 {
			return "", errors.New("unclosed markdown code fence in JSON output")
		}
		for _, tail := range lines[closeIdx+1:] {
			if strings.TrimSpace(tail) != "" {
				return "", errors.New("unexpected trailing content after JSON code fence")
			}
		}
		trimmed = strings.TrimSpace(strings.Join(lines[1:closeIdx], "\n"))
	}
	start := strings.IndexByte(trimmed, '{')
	if start < 0 {
		return "", errors.New("no JSON object found in model output")
	}
	return trimmed[start:], nil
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
