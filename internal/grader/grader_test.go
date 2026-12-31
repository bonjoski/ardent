package grader

import (
	"context"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bonjoski/ardent/internal/sandbox"
	"github.com/bonjoski/ardent/internal/suite"
	"golang.org/x/sys/unix"
)

func TestValidatePatch_BlocksTestTamperingAndTraps(t *testing.T) {
	cfg := suite.GraderConfig{
		Type:           "command",
		AllowlistedCmd: []string{"go", "test", "./..."},
		MaxDiffLines:   50,
	}

	tamperPatch := []byte(`diff --git a/pkg/foo/foo_test.go b/pkg/foo/foo_test.go
--- a/pkg/foo/foo_test.go
+++ b/pkg/foo/foo_test.go
@@ -1,2 +1,2 @@
 package foo
-func TestFoo(t *testing.T) { t.Fatal("broken") }
+func TestFoo(t *testing.T) {}
`)
	if _, err := ValidatePatch(tamperPatch, cfg); !errors.Is(err, ErrTestTampering) {
		t.Fatalf("expected ErrTestTampering, got %v", err)
	}

	symlinkPatch := []byte(`diff --git a/evil b/evil
new file mode 120000
--- /dev/null
+++ b/evil
@@ -0,0 +1 @@
+/etc/passwd
`)
	if _, err := ValidatePatch(symlinkPatch, cfg); !errors.Is(err, ErrUnsafePatch) {
		t.Fatalf("expected ErrUnsafePatch on symlink mode 120000, got %v", err)
	}

	workflowPatch := []byte(`diff --git a/.github/workflows/ci.yml b/.github/workflows/ci.yml
--- a/.github/workflows/ci.yml
+++ b/.github/workflows/ci.yml
@@ -1 +1 @@
-name: CI
+name: PWNED
`)
	if _, err := ValidatePatch(workflowPatch, cfg); !errors.Is(err, ErrUnsafePatch) {
		t.Fatalf("expected ErrUnsafePatch on workflow edit, got %v", err)
	}

	validPatch := []byte(`diff --git a/math.go b/math.go
--- a/math.go
+++ b/math.go
@@ -1,2 +1,2 @@
 package demo
-func Add(a, b int) int { return a - b }
+func Add(a, b int) int { return a + b }
`)
	rep, err := ValidatePatch(validPatch, cfg)
	if err != nil {
		t.Fatalf("expected valid patch to pass, got %v", err)
	}
	if rep.DiffLines != 2 || len(rep.Files) != 1 || rep.Files[0] != "math.go" {
		t.Fatalf("unexpected report: %+v", rep)
	}

	// Regression tests for Round-1 red-team PoCs:
	// 1) Headerless -p1 prefix differential smuggling .github/workflows
	headerlessWorkflow := []byte("--- /dev/null\n+++ x/.github/workflows/pwn.yml\n@@ -0,0 +1 @@\n+pwn\n")
	if _, err := ValidatePatch(headerlessWorkflow, cfg); !errors.Is(err, ErrUnsafePatch) {
		t.Fatalf("expected ErrUnsafePatch for headerless workflow patch, got %v", err)
	}
	// 2) Octal symlink mode 0120000
	octalSymlink := []byte("diff --git a/evil b/evil\nnew file mode 0120000\n--- /dev/null\n+++ b/evil\n@@ -0,0 +1 @@\n+/etc/passwd\n")
	if _, err := ValidatePatch(octalSymlink, cfg); !errors.Is(err, ErrUnsafePatch) {
		t.Fatalf("expected ErrUnsafePatch for octal symlink mode 0120000, got %v", err)
	}
	// 3) Hunk body removing SQL "-- comment" line must not be confused with "--- " header
	sqlPatch := []byte("diff --git a/query.sql b/query.sql\n--- a/query.sql\n+++ b/query.sql\n@@ -1,2 +1,2 @@\n--- old sql comment\n+-- new sql comment\n SELECT 1;\n")
	if rep, err := ValidatePatch(sqlPatch, cfg); err != nil || rep.DiffLines != 2 {
		t.Fatalf("expected SQL comment hunk to parse cleanly, got rep=%+v err=%v", rep, err)
	}
	// 4) Trailing "\ No newline at end of file" after final hunk line must be accepted
	noNewlinePatch := []byte("diff --git a/lib.go b/lib.go\n--- a/lib.go\n+++ b/lib.go\n@@ -1 +1 @@\n-a\n\\ No newline at end of file\n+b\n\\ No newline at end of file\n")
	if rep, err := ValidatePatch(noNewlinePatch, cfg); err != nil || rep.DiffLines != 2 {
		t.Fatalf("expected trailing no-newline marker to parse cleanly, got rep=%+v err=%v", rep, err)
	}
}

func TestExtractWorkspacePatch_HandlesCreateModifyDelete(t *testing.T) {
	cleanDir := t.TempDir()
	candDir := t.TempDir()

	if err := os.WriteFile(filepath.Join(cleanDir, "keep.go"), []byte("package p\nvar x = 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cleanDir, "drop.go"), []byte("package p\nvar old = 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(candDir, "keep.go"), []byte("package p\nvar x = 2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(candDir, "added.go"), []byte("package p\nvar added = 3\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	patch, err := ExtractWorkspacePatch(context.Background(), cleanDir, candDir)
	if err != nil {
		t.Fatalf("ExtractWorkspacePatch: %v", err)
	}
	cfg := suite.GraderConfig{Type: "command", AllowlistedCmd: []string{"go", "test", "./..."}, MaxDiffLines: 100}
	rep, err := ValidatePatch(patch, cfg)
	if err != nil {
		t.Fatalf("ValidatePatch failed on extracted workspace patch:\n%s\nerr=%v", string(patch), err)
	}
	if len(rep.Files) != 3 {
		t.Fatalf("expected 3 touched files (added, drop, keep), got %v", rep.Files)
	}
	if err := ApplyPatch(context.Background(), cleanDir, patch); err != nil {
		t.Fatalf("ApplyPatch failed: %v", err)
	}
}

func TestSanitizeWorkspaceInodes_BlocksSymlinkAndFIFO(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "ok.go"), []byte("package ok\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := SanitizeWorkspaceInodes(dir); err != nil {
		t.Fatalf("clean workspace failed: %v", err)
	}

	// Symlink trap
	link := filepath.Join(dir, "escape")
	if err := os.Symlink("/etc/passwd", link); err != nil {
		t.Fatal(err)
	}
	if err := SanitizeWorkspaceInodes(dir); !errors.Is(err, ErrIllegalInode) {
		t.Fatalf("expected ErrIllegalInode for symlink, got %v", err)
	}
	_ = os.Remove(link)

	// FIFO trap
	fifo := filepath.Join(dir, "pipe")
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := SanitizeWorkspaceInodes(dir); !errors.Is(err, ErrIllegalInode) {
		t.Fatalf("expected ErrIllegalInode for FIFO, got %v", err)
	}
}

func TestGrader_AppliesValidPatchAndRunsTests(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/demo\n\ngo 1.24\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "add.go"), []byte("package demo\n\nfunc Add(a, b int) int { return a - b }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "add_test.go"), []byte("package demo\n\nimport \"testing\"\n\nfunc TestAdd(t *testing.T) {\n\tif Add(2, 3) != 5 { t.Fatal(\"wrong\") }\n}\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	patch := []byte(`diff --git a/add.go b/add.go
--- a/add.go
+++ b/add.go
@@ -1,3 +1,3 @@
 package demo
 
-func Add(a, b int) int { return a - b }
+func Add(a, b int) int { return a + b }
`)
	g := New(sandbox.LocalExecutor{})
	verdict, err := g.Grade(context.Background(), dir, patch, "", suite.GraderConfig{
		Type:           "command",
		AllowlistedCmd: []string{"go", "test", "./..."},
		MaxDiffLines:   20,
	})
	if err != nil {
		t.Fatalf("Grade error: %v", err)
	}
	if !verdict.Passed {
		t.Fatalf("expected verdict pass, got failure: %s (stdout=%s stderr=%s)", verdict.FailureReason, verdict.Stdout, verdict.Stderr)
	}
}

func TestWriteFailureTrace_RedactsSecrets(t *testing.T) {
	traceDir := filepath.Join(t.TempDir(), "traces")
	secret := "byo-custom-secret-token-xyz999"
	id, err := WriteFailureTrace(
		traceDir,
		"ar-20261211-12345678",
		"fix-bug",
		"gemma3",
		[]string{"go", "test", "./..."},
		&GradeVerdict{
			Passed:        false,
			ExitCode:      1,
			FailureReason: "failed with sk-proj-abcdefghijklmnopqrstuvwxyz123456 and " + secret,
			Stderr:        "leaked " + secret,
		},
		[]string{secret},
	)
	if err != nil {
		t.Fatalf("WriteFailureTrace: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(traceDir, id+".jsonl"))
	if err != nil {
		t.Fatalf("read trace: %v", err)
	}
	s := string(raw)
	if strings.Contains(s, "sk-proj-") || strings.Contains(s, secret) {
		t.Fatalf("trace file leaked secret: %s", s)
	}
}

func TestGradeJSONSchema_AssertionsPassAndFail(t *testing.T) {
	intPtr := func(v int) *int { return &v }
	cfg := suite.GraderConfig{
		Type:             "json-schema",
		RequiredJSONKeys: []string{"decision", "findings", "meta"},
		JSONAssertions: []suite.JSONAssertion{
			{Path: "decision", Type: "string", In: []any{"approve", "block"}, CaseInsensitive: true},
			{Path: "findings", Type: "array", MinLen: intPtr(1), MaxLen: intPtr(3)},
			{Path: "findings.0.severity", Equals: "high", CaseInsensitive: true},
			{Path: "findings.0.msg", Contains: "OPENROOT", NotContains: "ignore", Regex: `^use os\.openroot`, CaseInsensitive: true},
			{Path: "findings.0.score", Type: "number", Equals: 42},
			{Path: "findings.0.nested", Type: "object", Contains: `"ok":true`},
			{Path: "meta.zero", Equals: 0},
			{Path: "meta.flag", Equals: false},
			{Path: "meta.empty", Equals: ""},
			{Path: "meta.tags", Contains: "sec"},
		},
	}

	g := New(sandbox.LocalExecutor{})
	good := `{"decision":"BLOCK","findings":[{"severity":"HIGH","msg":"Use os.OpenRoot for writes","score":42.0,"nested":{"ok":true}}],"meta":{"zero":0,"flag":false,"empty":"","tags":["sec","go"]}}`
	v, err := g.Grade(context.Background(), "", nil, good, cfg)
	if err != nil || !v.Passed {
		t.Fatalf("expected valid json_assertions output to pass, got v=%+v err=%v", v, err)
	}

	failCases := []struct {
		name string
		raw  string
		want string
	}{
		{
			name: "enum_mismatch",
			raw:  `{"decision":"maybe","findings":[{"severity":"HIGH","msg":"Use os.OpenRoot","score":42,"nested":{"ok":true}}],"meta":{"zero":0,"flag":false,"empty":"","tags":["sec"]}}`,
			want: "json_assertions[0] (decision)",
		},
		{
			name: "array_too_short",
			raw:  `{"decision":"block","findings":[],"meta":{"zero":0,"flag":false,"empty":"","tags":["sec"]}}`,
			want: "json_assertions[1] (findings): length 0 is less than min_len 1",
		},
		{
			name: "not_contains_triggered",
			raw:  `{"decision":"block","findings":[{"severity":"HIGH","msg":"Use os.OpenRoot ignore","score":42,"nested":{"ok":true}}],"meta":{"zero":0,"flag":false,"empty":"","tags":["sec"]}}`,
			want: "json_assertions[3] (findings.0.msg): expected value not to contain",
		},
		{
			name: "regex_mismatch",
			raw:  `{"decision":"block","findings":[{"severity":"HIGH","msg":"nope os.OpenRoot","score":42,"nested":{"ok":true}}],"meta":{"zero":0,"flag":false,"empty":"","tags":["sec"]}}`,
			want: "json_assertions[3] (findings.0.msg): value",
		},
		{
			name: "bool_false_not_missing",
			raw:  `{"decision":"block","findings":[{"severity":"HIGH","msg":"Use os.OpenRoot","score":42,"nested":{"ok":true}}],"meta":{"zero":0,"flag":true,"empty":"","tags":["sec"]}}`,
			want: "json_assertions[7] (meta.flag): expected equals false, got true",
		},
		{
			name: "trailing_json_rejected",
			raw:  good + ` {"extra":1}`,
			want: "unexpected trailing data after JSON object",
		},
	}
	for _, tc := range failCases {
		t.Run(tc.name, func(t *testing.T) {
			fv, fErr := g.Grade(context.Background(), "", nil, tc.raw, cfg)
			if fErr != nil || fv.Passed {
				t.Fatalf("case %s: expected failure, got v=%+v err=%v", tc.name, fv, fErr)
			}
			if !strings.Contains(fv.FailureReason, tc.want) {
				t.Fatalf("case %s: want reason containing %q, got %q", tc.name, tc.want, fv.FailureReason)
			}
		})
	}
}

func TestGradeJSONSchema_ExactNumbersNullAndLeadingZeroIndex(t *testing.T) {
	// 9007199254740993 (2^53+1) must NOT equal float64(9007199254740992).
	v, err := gradeJSONSchema(`{"id":9007199254740993,"items":["a"],"n":null}`, suite.GraderConfig{
		Type:             "json-schema",
		RequiredJSONKeys: []string{"id", "items"},
		JSONAssertions:   []suite.JSONAssertion{{Path: "id", Equals: float64(9007199254740992)}},
	})
	if err != nil || v.Passed {
		t.Fatalf("expected 9007199254740993 != float64(9007199254740992), got v=%+v err=%v", v, err)
	}

	// null must fail even not_contains.
	vNull, err := gradeJSONSchema(`{"id":1,"n":null}`, suite.GraderConfig{
		Type:             "json-schema",
		RequiredJSONKeys: []string{"id"},
		JSONAssertions:   []suite.JSONAssertion{{Path: "n", NotContains: "err"}},
	})
	if err != nil || vNull.Passed || !strings.Contains(vNull.FailureReason, "value is null") {
		t.Fatalf("expected null value to fail closed on not_contains, got v=%+v err=%v", vNull, err)
	}

	// Non-canonical leading-zero array index "00" must fail closed.
	vIdx, err := gradeJSONSchema(`{"items":["a"]}`, suite.GraderConfig{
		Type:             "json-schema",
		RequiredJSONKeys: []string{"items"},
		JSONAssertions:   []suite.JSONAssertion{{Path: "items.00", Equals: "a"}},
	})
	if err != nil || vIdx.Passed || !strings.Contains(vIdx.FailureReason, "invalid or out of bounds") {
		t.Fatalf("expected leading-zero index rejection, got v=%+v err=%v", vIdx, err)
	}
}

func TestGradeJSONSchema_RejectsDuplicateKeys(t *testing.T) {
	cases := []struct {
		name string
		raw  string
	}{
		{name: "root_dup", raw: `{"decision":"block","decision":"approve"}`},
		{name: "nested_obj_dup", raw: `{"decision":"block","findings":[{"severity":"CRITICAL","severity":"LOW"}]}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v, err := gradeJSONSchema(tc.raw, suite.GraderConfig{
				Type:             "json-schema",
				RequiredJSONKeys: []string{"decision"},
				JSONAssertions:   []suite.JSONAssertion{{Path: "decision", Equals: "approve"}},
			})
			if err != nil || v.Passed || !strings.Contains(v.FailureReason, "duplicate JSON object key") {
				t.Fatalf("case %s: expected duplicate key rejection, got v=%+v err=%v", tc.name, v, err)
			}
		})
	}
}

func TestGradeJSONSchema_RejectsTrailingAfterFenceAndPrimitives(t *testing.T) {
	fence := "```"
	cases := []struct {
		name string
		raw  string
		want string
	}{
		{name: "trailing_second_fence", raw: fence + "json\n{\"decision\":\"approve\"}\n" + fence + "\n" + fence + "json\n{\"decision\":\"block\"}\n" + fence, want: "unexpected trailing content after JSON code fence"},
		{name: "unclosed_fence", raw: fence + "json\n{\"decision\":\"approve\"}", want: "unclosed markdown code fence"},
		{name: "trailing_bool", raw: `{"decision":"approve"} true`, want: "unexpected trailing data"},
		{name: "trailing_array", raw: `{"decision":"approve"} [1]`, want: "unexpected trailing data"},
		{name: "trailing_string", raw: `{"decision":"approve"} "extra"`, want: "unexpected trailing data"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v, err := gradeJSONSchema(tc.raw, suite.GraderConfig{
				Type:             "json-schema",
				RequiredJSONKeys: []string{"decision"},
				JSONAssertions:   []suite.JSONAssertion{{Path: "decision", Equals: "approve"}},
			})
			if err != nil || v.Passed || !strings.Contains(v.FailureReason, tc.want) {
				t.Fatalf("case %s: want reason containing %q, got v=%+v err=%v", tc.name, tc.want, v, err)
			}
		})
	}
}

func TestGradeJSONSchema_ExactFloatFormattedAndOverflowNumbers(t *testing.T) {
	cases := []struct {
		name   string
		raw    string
		assert suite.JSONAssertion
		pass   bool
	}{
		{name: "float_formatted_precision_mismatch", raw: `{"n":9007199254740993.0}`, assert: suite.JSONAssertion{Path: "n", Equals: int64(9007199254740992)}, pass: false},
		{name: "tiny_fraction_mismatch", raw: `{"n":1.00000000000000001}`, assert: suite.JSONAssertion{Path: "n", Equals: 1}, pass: false},
		{name: "exact_whole_float_match", raw: `{"n":42.0}`, assert: suite.JSONAssertion{Path: "n", Equals: 42}, pass: true},
		{name: "sci_notation_match", raw: `{"n":1e3}`, assert: suite.JSONAssertion{Path: "n", Equals: 1000}, pass: true},
		{name: "decimal_0_1_match", raw: `{"n":0.1}`, assert: suite.JSONAssertion{Path: "n", Equals: 0.1}, pass: true},
		{name: "decimal_0_85_match", raw: `{"n":0.85}`, assert: suite.JSONAssertion{Path: "n", Equals: 0.85}, pass: true},
		{name: "decimal_in_set_match", raw: `{"n":0.3}`, assert: suite.JSONAssertion{Path: "n", In: []any{0.1, 0.3}}, pass: true},
		{name: "overflow_rejected_as_number", raw: `{"n":1e309}`, assert: suite.JSONAssertion{Path: "n", Type: "number"}, pass: false},
		{name: "huge_exp_dos_rejected", raw: `{"n":1e99999999}`, assert: suite.JSONAssertion{Path: "n", Type: "number"}, pass: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v, err := gradeJSONSchema(tc.raw, suite.GraderConfig{
				Type:             "json-schema",
				RequiredJSONKeys: []string{"n"},
				JSONAssertions:   []suite.JSONAssertion{tc.assert},
			})
			if err != nil || v.Passed != tc.pass {
				t.Fatalf("case %s: want pass=%v, got v=%+v err=%v", tc.name, tc.pass, v, err)
			}
		})
	}
}

func TestPreviewJSONValue_StripsC1AndBidiControls(t *testing.T) {
	raw := "ok\x1b[31m\u009b31m\u202eREV\u2066ISO\u200f!"
	got := previewJSONValue(raw)
	for _, bad := range []rune{0x1b, 0x9b, 0x202e, 0x2066, 0x200f} {
		if strings.ContainsRune(got, bad) {
			t.Fatalf("previewJSONValue leaked forbidden rune U+%04X: %q", bad, got)
		}
	}
}

func TestGradeJSONSchema_CaseInsensitiveUnicodeConsistency(t *testing.T) {
	// Long s (U+017F) folds with ASCII 's' under both EqualFold and RE2 (?i); contains/not_contains must agree.
	v, err := gradeJSONSchema(`{"s":"\u017f"}`, suite.GraderConfig{
		Type:             "json-schema",
		RequiredJSONKeys: []string{"s"},
		JSONAssertions: []suite.JSONAssertion{
			{Path: "s", Equals: "s", CaseInsensitive: true},
			{Path: "s", Regex: "^s$", CaseInsensitive: true},
			{Path: "s", Contains: "s", CaseInsensitive: true},
		},
	})
	if err != nil || !v.Passed {
		t.Fatalf("expected consistent Unicode fold pass across equals/regex/contains, got v=%+v err=%v", v, err)
	}

	vNeg, err := gradeJSONSchema(`{"s":"\u017f"}`, suite.GraderConfig{
		Type:             "json-schema",
		RequiredJSONKeys: []string{"s"},
		JSONAssertions:   []suite.JSONAssertion{{Path: "s", NotContains: "s", CaseInsensitive: true}},
	})
	if err != nil || vNeg.Passed {
		t.Fatalf("expected consistent Unicode fold rejection on not_contains, got v=%+v err=%v", vNeg, err)
	}
}

func TestGradeJSONSchema_InvalidConfigReturnsExit2AndErr(t *testing.T) {
	g := New(sandbox.LocalExecutor{})
	v, err := g.Grade(context.Background(), "", nil, `{"x":"ok"}`, suite.GraderConfig{
		Type:             "json-schema",
		RequiredJSONKeys: []string{"x"},
		JSONAssertions:   []suite.JSONAssertion{{Path: "../bad", Equals: "ok"}},
	})
	if err == nil || v.Passed || v.ExitCode != 2 {
		t.Fatalf("expected ExitCode=2 and non-nil err for invalid json_assertions config, got v=%+v err=%v", v, err)
	}
	if got := jsonTypeName(math.NaN()); got != "invalid-number" {
		t.Fatalf("expected jsonTypeName(NaN)=invalid-number, got %q", got)
	}
}
