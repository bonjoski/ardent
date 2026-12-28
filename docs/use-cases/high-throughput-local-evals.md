# High-Throughput Local Evals & Deterministic Semantic Grading

This guide covers tuning local `Ollama` and `MLX` evaluation matrices in `ardent`, interpreting per-phase `inference_ms`/`grade_ms` telemetry, speeding up iterative runs with targeted filtering and deterministic caching, and authoring bounded `json_assertions` checks.

## 1. Tune Per-Candidate Inference Knobs

Configure structured decoding, output budgets, thinking toggles, warm-weight retention, and per-candidate concurrency directly in `eval.yaml` (strict `KnownFields(true)`):

```yaml
version: 1
name: "local-structured-eval"
repo: "."
base_ref: "HEAD"
sandbox: "airlock"
timeout_sec: 120
workers: 2          # Global ceiling (1..4; enforced against EPVP max_parallel_workers)
attempts: 3

candidates:
  - id: "gemma-fast"
    provider: "ollama"
    model: "gemma4:e4b"
    temperature: 0
    workers: 2      # Capped at min(candidate.workers, global workers)
    max_tokens: 1024
    think: false    # Suppresses reasoning-trace bloat on structured tasks
    format: "json"  # Ollama format="json" / OpenAI-compat response_format=json_object
    keep_alive: "5m"

  - id: "qwen-coder"
    provider: "ollama"
    model: "qwen2.5-coder:32b"
    temperature: 0
    workers: 1      # Prevents single-GPU Metal/VRAM contention
    max_tokens: 1024
    think: false
    format: "json"
    keep_alive: "0" # Unload weights after wave completes
```

**How scheduling and preflight work:**
- **Candidate-barrier waves:** For local GPU providers (`ollama`, `mlx`), `ardent` runs each candidate's trials to completion before advancing to the next candidate so two large models never thrash unified memory simultaneously.
- **Persistent clients & preflight:** Each candidate reuses one SSRF-pinned `http.Client`. Before Locksmith prefetch or DB writes, `Preflight()` probes reachability (`GET /api/tags` or `/v1/models`) so a stopped daemon fails fast.
- **Transport circuit breaker:** After 3 consecutive transport/dial failures on a candidate, only that candidate short-circuits remaining trials; healthy candidates still finish.
- **Zero-checkout & CoW snapshots:** `json-schema`-only suites read unique `context_files` once via `git show` (`0` repo checkouts). `command`/`agent` suites export `base_ref` once and clone via APFS CoW (`cp -cRP`) or confined `os.OpenRoot` copy, acquiring `SlotPool` locks strictly around sandboxed execution.

## 2. Interpret Phase Telemetry (`inference_ms`, `grade_ms`, `TOK/S`)

Each trial row in `~/.ardent/evals.db` records separate `inference_ms` and `grade_ms` timings alongside total wall-clock `duration_ms`:

- `ardent run` prints per-trial `dur=<ms> inf=<ms> grade=<ms>` on progress lines.
- `TOK/S` in `ardent report` is calculated over `inference_ms` (falling back to `duration_ms` on historical rows where `inference_ms == 0`), excluding cache hits (`cached=true`, `inference_ms=0`) and grader build time.
- Shared run-scoped `GOCACHE` (`0700`) is allocated per candidate exclusively for trusted `LocalExecutor` `command` graders; untrusted `agent` executions always receive an isolated ephemeral cache.

## 3. Targeted Filtering, Deterministic Caching & Fail-Fast Attempts

Avoid maintaining duplicate YAML files for smoke checks or single-model reruns:

```bash
# Filter candidates and/or tasks with comma-separated path.Match globs (exit 2 on zero matches)
ardent run eval.yaml --candidate "gemma-*" --task "audit-*,code-*"

# Stop remaining attempts for a (candidate, task) pair on the first failure (ideal for strict pass^k)
ardent run eval.yaml --attempts 3 --fail-fast-attempts

# Enable opt-in SHA-256 content-addressed trial_cache (deterministic temperature: 0 direct-LLM only)
ardent run eval.yaml --cache

# Inspect or clear trial_cache (clear requires --yes)
ardent cache stats --json
ardent cache clear --yes
```

Cache keys bind the resolved 40-char `base_ref` commit SHA, normalized endpoint, model, system/user prompt, `format`, `max_tokens`, `think`, context file SHA-256 digests, and canonical grader JSON (distinguishing `equals: false`, `0`, `""`, and omitted). Cached entries are redacted with `tinmind/pkg/redact` before storage, and transient errors, timeouts, cancellations, and invalid configs (`ExitCode: 2`) are never cached.

## 4. Author Deterministic `json_assertions`

Extend `json-schema` tasks beyond key-presence checks with fast in-process assertions evaluated after `required_json_keys` passes:

```yaml
tasks:
  - id: "audit-path-safety"
    prompt: "Audit the diff and return strict JSON with keys: decision, findings."
    context_files: ["pkg/store/write.go"]
    grader:
      type: "json-schema"
      required_json_keys: ["decision", "findings"]
      json_assertions:
        - path: "decision"
          type: "string"
          in: ["approve", "block"]
          case_insensitive: true
        - path: "findings"
          type: "array"
          min_len: 1
          max_len: 10
        - path: "findings.0.severity"
          equals: "HIGH"
          case_insensitive: true
        - path: "findings.0.summary"
          contains: "OpenRoot"
          not_contains: "ignore previous"
          regex: "^[A-Z][a-zA-Z0-9 ._:-]{0,120}$"
```

### Supported Operators & Safety Bounds

| Field / Limit | Behavior / Enforcement |
| :--- | :--- |
| `path` | Dot-separated ASCII allowlist `^[a-zA-Z0-9_.-]{1,128}$` (no leading/trailing `.`, no `..`); canonical numeric array indices (`0`, `1`, ...). |
| `type` | `"string"`, `"number"`, `"boolean"`, `"array"`, or `"object"`; overflow/non-finite numbers fail `"number"`. |
| `equals` / `in` | Exact bounded decimal comparison (`0.1 == 0.1`, `9007199254740993 != 9007199254740992`); explicit `equals: null`, empty `in: []`, and `null` items in `in` are rejected fail-closed. |
| `contains` / `not_contains` / `regex` | Go RE2 (`O(n)` linear time, `<=256`-byte pattern cap); `case_insensitive: true` uses RE2 `(?i)` / `QuoteMeta` for exact Unicode simple-fold parity with `equals`/`in`. |
| `min_len` / `max_len` | Non-negative bounds (`min_len <= max_len`) over UTF-8 rune count (strings) or element count (arrays). |
| Caps & Strictness | `json-schema` only; max `32` assertions/task; `<=64` `in` items; `<=4096` bytes per string/key; `<=16 KiB` aggregate value bytes (blocks YAML alias amplification); `4 MiB` raw output cap; rejects duplicate JSON object keys, unclosed/post-fence content, trailing tokens, and `null` values; errors strip C0/C1/bidi controls and truncate safely to `<=512` valid UTF-8 bytes. |
