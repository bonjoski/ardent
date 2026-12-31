package grader

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/bonjoski/ardent/internal/sandbox"
	"github.com/bonjoski/ardent/internal/suite"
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

	if applyErr := ApplyPatch(ctx, cleanCheckout, patch); applyErr != nil {
		return &GradeVerdict{
			Passed:        false,
			ExitCode:      1,
			DiffLines:     report.DiffLines,
			FilesTouched:  report.Files,
			FailureReason: fmt.Sprintf("patch apply failed: %v", applyErr),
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
