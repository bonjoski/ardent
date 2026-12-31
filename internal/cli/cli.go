package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/bonjoski/ardent/internal/epvp"
	"github.com/bonjoski/ardent/internal/suite"
	"github.com/bonjoski/ardent/pkg/version"
)

// Run dispatches the ardent CLI with the provided context, arguments, and I/O streams.
func Run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stdout)
		return 1
	}

	var activePolicy epvp.Policy
	var policyActive bool
	if args[0] != "policy" && args[0] != "help" && args[0] != "-h" && args[0] != "--help" {
		var pErr error
		activePolicy, policyActive, pErr = epvp.LoadFromEnv()
		if pErr != nil {
			_, _ = fmt.Fprintf(stderr, "ardent: %v (hint: validate with 'ardent policy validate --stdin' or unset %s)\n", pErr, epvp.PolicyEnvVar)
			return 1
		}
	}

	switch args[0] {
	case "validate":
		return cmdValidate(args[1:], stdout, stderr, activePolicy, policyActive) //nolint:contextcheck // synchronous suite validation
	case "run":
		return cmdRun(ctx, args[1:], stdout, stderr, activePolicy, policyActive)
	case "list", "ls":
		return cmdList(args[1:], stdout, stderr) //nolint:contextcheck // synchronous store read
	case "report":
		return cmdReport(args[1:], stdout, stderr) //nolint:contextcheck // synchronous store read
	case "compare":
		return cmdCompare(args[1:], stdout, stderr) //nolint:contextcheck // synchronous store read
	case "cache":
		return cmdCache(args[1:], stdout, stderr) //nolint:contextcheck // synchronous store read/clear
	case "policy":
		return cmdPolicy(args[1:], stdin, stdout, stderr)
	case "version", "--version", "-v":
		return cmdVersion(args[1:], stdout, stderr)
	case "help", "-h", "--help":
		printUsage(stdout)
		return 0
	default:
		_, _ = fmt.Fprintf(stderr, "ardent: unknown command %q\n\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func normalizedVersion() string {
	return strings.TrimPrefix(strings.TrimSpace(version.Version), "v")
}

func printUsage(w io.Writer) {
	_, _ = fmt.Fprintf(w, `ardent v%s — Local sovereign model & prompt coding-task eval harness

Usage:
  ardent validate <eval.yaml> [--json]                  Validate suite schema, SSRF, and grader policies
  ardent run <eval.yaml> [flags]                        Execute matrix trials inside isolated sandboxes
  ardent list [--limit 25] [--json]                     List recorded eval runs from ~/.ardent/evals.db
  ardent report <run-id> [--markdown] [--json]          Render per-candidate leaderboard for a run
  ardent compare <run-a> <run-b> [--markdown] [--json]  Compare two runs side-by-side
  ardent cache <stats|clear> [flags]                    Inspect or truncate deterministic trial_cache
  ardent policy <manifest|validate> [flags]             Inspect PPMS v1 manifest or validate EPVP 1.0 policy (--stdin)
  ardent version [--json]                               Print version
`, normalizedVersion())
}

// parseInterspersedFlags reorders flags appearing after positional arguments before calling fs.Parse,
// so documented commands like `ardent run examples/eval.yaml --workers 2 --attempts 3` work intuitively.
func parseInterspersedFlags(fs *flag.FlagSet, args []string) error {
	boolFlags := make(map[string]bool)
	knownFlags := make(map[string]bool)
	type boolFlagger interface {
		IsBoolFlag() bool
	}
	fs.VisitAll(func(f *flag.Flag) {
		knownFlags[f.Name] = true
		if bf, ok := f.Value.(boolFlagger); ok && bf.IsBoolFlag() {
			boolFlags[f.Name] = true
		}
	})

	var flagsPart, posPart []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			posPart = append(posPart, args[i+1:]...)
			break
		}
		if strings.HasPrefix(arg, "-") && arg != "-" {
			flagsPart = append(flagsPart, arg)
			trimmed := strings.TrimLeft(arg, "-")
			if !strings.Contains(trimmed, "=") && knownFlags[trimmed] && !boolFlags[trimmed] && i+1 < len(args) {
				i++
				flagsPart = append(flagsPart, args[i])
			}
			continue
		}
		posPart = append(posPart, arg)
	}
	reordered := append(flagsPart, posPart...)
	return fs.Parse(reordered)
}

func cmdValidate(args []string, stdout, stderr io.Writer, activePolicy epvp.Policy, policyActive bool) int {
	fs := flag.NewFlagSet("validate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	asJSON := fs.Bool("json", false, "emit JSON output")
	if err := parseInterspersedFlags(fs, args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		_, _ = fmt.Fprintln(stderr, "usage: ardent validate <eval.yaml> [--json]")
		return 2
	}
	s, err := suite.LoadFile(fs.Arg(0))
	if err != nil {
		if *asJSON {
			_ = json.NewEncoder(stdout).Encode(map[string]any{"valid": false, "error": err.Error()})
		} else {
			_, _ = fmt.Fprintf(stderr, "invalid suite: %v\n", err)
		}
		return 1
	}
	if policyActive {
		if pErr := activePolicy.EnforceSuite(s, 0, 0, 0); pErr != nil {
			if *asJSON {
				_ = json.NewEncoder(stdout).Encode(map[string]any{"valid": false, "error": pErr.Error()})
			} else {
				_, _ = fmt.Fprintf(stderr, "policy violation: %v\n", pErr)
			}
			return 1
		}
	}
	if *asJSON {
		_ = json.NewEncoder(stdout).Encode(map[string]any{
			"valid":      true,
			"name":       s.Name,
			"sandbox":    s.Sandbox,
			"workers":    s.Workers,
			"attempts":   s.Attempts,
			"candidates": len(s.Candidates),
			"tasks":      len(s.Tasks),
		})
	} else {
		_, _ = fmt.Fprintf(stdout, "valid suite %q (sandbox=%s, workers=%d, candidates=%d, tasks=%d, attempts=%d)\n",
			s.Name, s.Sandbox, s.Workers, len(s.Candidates), len(s.Tasks), s.Attempts)
	}
	return 0
}

func cmdVersion(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("version", flag.ContinueOnError)
	fs.SetOutput(stderr)
	asJSON := fs.Bool("json", false, "emit JSON output")
	if err := parseInterspersedFlags(fs, args); err != nil {
		return 2
	}
	v := normalizedVersion()
	if *asJSON {
		_ = json.NewEncoder(stdout).Encode(map[string]string{"name": "ardent", "version": v})
	} else {
		_, _ = fmt.Fprintf(stdout, "ardent v%s\n", v)
	}
	return 0
}
