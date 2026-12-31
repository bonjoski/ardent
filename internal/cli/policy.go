package cli

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/bonjoski/ardent/internal/epvp"
)

func cmdPolicy(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	const usage = `Usage: ardent policy <manifest|validate> [flags]

PPMS v1 / EPVP 1.0 policy introspection and delegated validation.

Subcommands:
  manifest [--json]      Print Ardent's canonical PPMS v1 policy manifest JSON
  validate --stdin       Validate an EPVP 1.0 policy envelope piped on stdin
`
	if len(args) < 1 {
		_, _ = fmt.Fprint(stdout, usage)
		return 2
	}

	sub, rest := args[0], args[1:]
	switch sub {
	case "help", "-h", "--help":
		_, _ = fmt.Fprint(stdout, usage)
		return 0
	case "manifest":
		return cmdPolicyManifest(rest, stdout, stderr)
	case "validate":
		return cmdPolicyValidate(rest, stdin, stdout, stderr)
	default:
		_, _ = fmt.Fprintf(stderr, "ardent policy: unknown subcommand %q\n\n%s", sub, usage)
		return 2
	}
}

func cmdPolicyManifest(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("policy manifest", flag.ContinueOnError)
	fs.SetOutput(stderr)
	asJSON := fs.Bool("json", true, "emit PPMS v1 manifest as JSON")
	if err := parseInterspersedFlags(fs, args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		_, _ = fmt.Fprintln(stderr, "usage: ardent policy manifest [--json]")
		return 2
	}
	if !*asJSON {
		_, _ = fmt.Fprintln(stderr, "ardent policy manifest only supports JSON output")
		return 2
	}
	raw := epvp.ManifestBytes()
	if _, err := stdout.Write(raw); err != nil {
		_, _ = fmt.Fprintf(stderr, "write manifest: %v\n", err)
		return 1
	}
	if len(raw) > 0 && raw[len(raw)-1] != '\n' {
		_, _ = fmt.Fprintln(stdout)
	}
	return 0
}

func cmdPolicyValidate(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if stdin == nil {
		stdin = os.Stdin
	}
	fs := flag.NewFlagSet("policy validate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	useStdin := fs.Bool("stdin", false, "read EPVP 1.0 JSON validation envelope from stdin (required)")
	if err := parseInterspersedFlags(fs, args); err != nil {
		return 2
	}
	// STRIDE Information Disclosure invariant: never accept policy payloads via argv.
	if !*useStdin || fs.NArg() != 0 {
		_, _ = fmt.Fprintln(stderr, "usage: ardent policy validate --stdin")
		return 2
	}
	resp := epvp.ValidateReader(stdin)
	if err := json.NewEncoder(stdout).Encode(resp); err != nil {
		_, _ = fmt.Fprintf(stderr, "encode validation response: %v\n", err)
		return 1
	}
	if !resp.Valid {
		return 1
	}
	return 0
}
