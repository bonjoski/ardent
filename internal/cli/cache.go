package cli

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"

	"github.com/bonjoski/ardent/internal/store"
)

func cmdCache(args []string, stdout, stderr io.Writer) int {
	const usage = `Usage: ardent cache <stats|clear> [flags]

Manage the deterministic SHA-256 SQLite trial_cache table.

Subcommands:
  stats [--db ...] [--json]   Print cached entry count, approximate size, and timestamps
  clear [--db ...] [--yes]    Truncate all entries from trial_cache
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
	case "stats":
		return cmdCacheStats(rest, stdout, stderr)
	case "clear":
		return cmdCacheClear(rest, stdout, stderr)
	default:
		_, _ = fmt.Fprintf(stderr, "ardent cache: unknown subcommand %q\n\n%s", sub, usage)
		return 2
	}
}

func cmdCacheStats(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("cache stats", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dbPath := fs.String("db", "", "override SQLite leaderboard DB path")
	asJSON := fs.Bool("json", false, "emit JSON output")
	if err := parseInterspersedFlags(fs, args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		_, _ = fmt.Fprintln(stderr, "usage: ardent cache stats [--db ...] [--json]")
		return 2
	}
	st, err := store.Open(*dbPath)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "open store failed: %v\n", err)
		return 1
	}
	defer func() { _ = st.Close() }()

	stats, err := st.TrialCacheStats()
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "cache stats failed: %v\n", err)
		return 1
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(stats)
		return 0
	}
	oldest := stats.OldestAt
	if oldest == "" {
		oldest = "(none)"
	}
	newest := stats.NewestAt
	if newest == "" {
		newest = "(none)"
	}
	_, _ = fmt.Fprintf(stdout, "Entries:     %d\nApprox size: %d bytes\nOldest:      %s\nNewest:      %s\n",
		stats.Entries, stats.ApproxBytes, oldest, newest)
	return 0
}

func cmdCacheClear(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("cache clear", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dbPath := fs.String("db", "", "override SQLite leaderboard DB path")
	yes := fs.Bool("yes", false, "confirm truncating trial_cache")
	asJSON := fs.Bool("json", false, "emit JSON output")
	if err := parseInterspersedFlags(fs, args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		_, _ = fmt.Fprintln(stderr, "usage: ardent cache clear [--db ...] [--yes]")
		return 2
	}
	if !*yes {
		_, _ = fmt.Fprintln(stderr, "refusing to clear trial_cache without --yes")
		return 2
	}
	st, err := store.Open(*dbPath)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "open store failed: %v\n", err)
		return 1
	}
	defer func() { _ = st.Close() }()

	removed, err := st.ClearTrialCache()
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "cache clear failed: %v\n", err)
		return 1
	}
	if *asJSON {
		_ = json.NewEncoder(stdout).Encode(map[string]int64{"cleared": removed})
	} else {
		_, _ = fmt.Fprintf(stdout, "Cleared %d cached trial entries.\n", removed)
	}
	return 0
}
