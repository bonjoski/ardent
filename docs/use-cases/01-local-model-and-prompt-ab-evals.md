# Local Model & Prompt A/B Evals with `ardent`

This guide walks through benchmarking local open-weight models (`Ollama` / `MLX`) and workspace prompt edits (`AGENTS.md`, system prompts, or agent CLI flags) reproducibly on your local repositories without risking host mutations or grader gaming.

## 1. Author an `eval.yaml` Suite

Create `eval.yaml` pointing at a local Git repository and pinned `base_ref`:

```yaml
version: 1
name: "agents-prompt-ab"
repo: "/path/to/your/repo"
base_ref: "HEAD"
sandbox: "aegisbox"     # "aegisbox" (Tier 2 microVM) or "airlock" (Tier 1 kernel jail)
timeout_sec: 120
workers: 2              # Hard ceiling: 4 (enforced host-wide via flock)
attempts: 3             # Computes unbiased pass@1 across attempts

candidates:
  - id: "gemma3-v1"
    provider: "ollama"  # Loopback-only 127.0.0.1:11434 (SSRF IP-pinned)
    model: "gemma3:12b"
    prompt_file: "prompts/agents-v1.md"

  - id: "gemma3-v2-lean"
    provider: "ollama"
    model: "gemma3:12b"
    prompt_file: "prompts/agents-v2-lean.md"

tasks:
  - id: "fix-race"
    prompt: "Fix the data race in storage.go without introducing a global mutex."
    context_files: ["storage.go"]
    grader:
      type: "command"
      allowlisted_cmd: ["go", "test", "-race", "./..."]
      max_diff_lines: 120
      allow_test_edits: false
```

## 2. Validate Before Executing

`ardent validate` parses with strict `KnownFields(true)` and checks SSRF bounds, default-deny grader binary allowlists, and `os.OpenRoot`-confined `prompt_file` references:

```bash
ardent validate eval.yaml
```

## 3. Run the Matrix & Inspect the Leaderboard

```bash
ardent run eval.yaml
```

Every trial:
1. Acquires a host-wide `flock` slot (max 2 concurrent by default, hard cap 4).
2. Exports a clean, `.git`-free snapshot of `base_ref` via `git archive` extracted through `os.OpenRoot`.
3. Collects a unified diff from the model (or sandboxed agent) and validates it against `max_diff_lines`, sensitive path rules, and protected test-file rules.
4. Applies the sanitized patch to the untouched checkout and runs `allowlisted_cmd` inside `airlock run --airgap` (`WAN=DENY`).
5. Scrubs all secrets with `tinmind/pkg/redact`, saves metrics to `~/.ardent/evals.db` (SQLite WAL), and writes a replayable trace to `~/.tinmind/traces/` on failure.

## 4. Compare Two Runs & Replay Failures

```bash
# List recent run IDs
ardent list

# Compare baseline vs revised run (ASCII, --markdown, or --json)
ardent compare ar-20261211-aaaaaaaa ar-20261211-bbbbbbbb --markdown

# Replay any failed trial's Tinmind trace
tinmind replay <trace-id>
```

## 5. Optional BYO-Key Cloud Endpoints with Amortized Locksmith Leases

To compare a local model against a personal HTTPS OpenAI-compatible endpoint without Touch ID storms:

```yaml
  - id: "frontier-baseline"
    provider: "openai-compat"
    endpoint: "https://api.openai.com/v1"
    model: "gpt-4.1-mini"
    locksmith_key: "OPENAI_API_KEY"
```

`ardent` calls `locksmith get OPENAI_API_KEY` **once** upfront before spawning workers, redacts the key value from `evals.db` and `tinmind` traces, and zeroizes the in-memory secret buffer before exiting.
