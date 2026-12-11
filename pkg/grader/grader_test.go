package grader

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bonjoski/ardent/pkg/sandbox"
	"github.com/bonjoski/ardent/pkg/suite"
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
