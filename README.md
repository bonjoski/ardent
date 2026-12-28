# Ardent (`bonjoski/ardent`)

[![CI](https://github.com/bonjoski/ardent/actions/workflows/ci.yml/badge.svg)](https://github.com/bonjoski/ardent/actions/workflows/ci.yml)
[![Paved-Road](https://github.com/bonjoski/ardent/actions/workflows/paved-road.yml/badge.svg)](https://github.com/bonjoski/ardent/actions/workflows/paved-road.yml)
[![CodeQL](https://github.com/bonjoski/ardent/actions/workflows/codeql.yml/badge.svg)](https://github.com/bonjoski/ardent/actions/workflows/codeql.yml)
[![Release](https://img.shields.io/github/v/release/bonjoski/ardent?color=blue)](https://github.com/bonjoski/ardent/releases)
[![Go Version](https://img.shields.io/badge/go-1.27%2B-00ADD8.svg?logo=go)](https://golang.org)
[![SLSA 2](https://slsa.dev/images/gh-badge-level2.svg)](https://slsa.dev)
[![Sigstore Cosign](https://img.shields.io/badge/Signed_with-Sigstore_Cosign-blueviolet.svg)](https://docs.sigstore.dev)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Zero-SaaS](https://img.shields.io/badge/SaaS-Zero_(100%25_Local)-blueviolet.svg)](#security--operational-guarantees)

> [!NOTE]
> **Developer Tooling & Safe Harbor Scope:** `ardent` is a 100% local, single-developer workstation utility (`go test -bench` for local models and prompts) built on standard OS primitives with zero cloud backends, zero network telemetry, and zero enterprise fleet control planes.

## Overview & Architecture

`ardent` is a pure-Go local model and prompt A/B benchmark harness that executes reproducible coding tasks against local open-weight models (`Ollama`, `MLX`) or sandboxed coding agents inside bounded [`aegisbox`](https://github.com/bonjoski/aegisbox) microVMs / [`airlock`](https://github.com/bonjoski/airlock) jails, grades sanitized diffs on clean checkouts, records redacted leaderboards in SQLite WAL (`~/.ardent/evals.db`), and captures replayable [`tinmind`](https://github.com/bonjoski/tinmind) traces on failures.

```mermaid
flowchart TD
    Suite["eval.yaml<br/>(Tasks x Models x Prompt Variants)"] --> Runner["ardent run<br/>(Bounded 2-Slot flock VM Pool)"]

    subgraph IsolatedEval ["Ephemeral Sandboxed Execution (Per Trial)"]
        Checkout["git archive Clean Checkout<br/>(Zero .git, os.OpenRoot Tar Extractor)"]
        Model["Model / Agent Candidate<br/>• Loopback-Pinned Ollama / MLX<br/>• Optional BYO-Key via Amortized Locksmith<br/>• Optional Sandboxed Agent in Aegisbox/Airlock"]
        Grader["Split-Brain Deterministic Grader<br/>(Rejects Test Tampering + Inode Traps,<br/>Runs in Airgapped Airlock)"]
    end

    subgraph Artifacts ["Local Results & Forensics"]
        DB[("~/.ardent/evals.db<br/>SQLite WAL Leaderboard")]
        TM["tinmind trace<br/>(~/.tinmind/traces/tm-*.jsonl)"]
        CM["coppermind (Optional --remember)<br/>Record winning prompt/model decision"]
    end

    Runner --> Checkout --> Model
    Model -->|"Validated Unified Diff Only"| Grader
    Grader --> DB
    Grader -.->|"On Failure"| TM
    DB -.-> CM
```

## Install

```bash
# Official Homebrew tap (macOS / Linux)
brew install bonjoski/tap/ardent

# Or build directly with Go 1.27+
go install github.com/bonjoski/ardent/cmd/ardent@latest
```

## 💡 Core Use Cases & Recipes

For walkthroughs, see [Local Model & Prompt A/B Evals](docs/use-cases/01-local-model-and-prompt-ab-evals.md) and [High-Throughput Local Evals & Semantic Grading](docs/use-cases/high-throughput-local-evals.md).

### Recipe 1: A/B Test Two Local Ollama Models on a Real Go Bugfix

```bash
ardent validate examples/eval.yaml
ardent run examples/eval.yaml --workers 2 --attempts 3
```

### Recipe 2: Regression-Test an `AGENTS.md` or Prompt Edit Side-by-Side

```bash
# Run baseline suite, then updated prompt suite, and compare deltas
ardent list
ardent compare ar-20261211-a1b2c3d4 ar-20261211-e5f6a7b8 --markdown
```

### Recipe 3: Replay a Failed Model Trial with `tinmind`

Every failing trial automatically writes a secret-redacted Event Envelope v1 trace to `~/.tinmind/traces/`:

```bash
ardent report ar-20261211-a1b2c3d4 --json | jq '.trials[] | select(.passed==false) | .trace_id'
tinmind replay tm-20261211-deadbeef
```

### Recipe 4: Persist the Winning Prompt/Model Decision in `coppermind`

```bash
ardent run examples/eval.yaml --remember
```

### Recipe 5: High-Throughput Local Evals with `json_assertions` & Caching

Tune local Ollama/MLX candidates with grammar-constrained JSON output (`format: "json"`), disabled thinking (`think: false`), bounded output budgets (`max_tokens`), warm-weight pinning (`keep_alive`), and per-candidate `workers` (serialized via local-GPU candidate barriers so two large models never thrash VRAM). Pair with deterministic `json_assertions`, glob filtering, `--fail-fast-attempts`, and opt-in SHA-256 `trial_cache` (`temperature: 0` direct-LLM calls only):

```yaml
candidates:
  - id: "fast-local"
    provider: "ollama"
    model: "gemma4:e4b"
    temperature: 0
    workers: 2
    max_tokens: 1024
    think: false
    format: "json"
    keep_alive: "5m"
tasks:
  - id: "audit-01"
    prompt: "Audit diff.go and return strict JSON with keys: decision, findings."
    context_files: ["diff.go"]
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
```

```bash
ardent run eval.yaml --candidate "fast-*" --task "audit-*" --cache --fail-fast-attempts
ardent cache stats
ardent cache clear --yes
```

See [High-Throughput Local Evals & Semantic Grading](docs/use-cases/high-throughput-local-evals.md) for full tuning, `inference_ms`/`grade_ms` telemetry, and assertion bounds.

## Security & Operational Guarantees

| Dimension | Guarantee | Mechanism |
| :--- | :--- | :--- |
| **Daily Dev Turn Hop Tax** | `0ms` | Strictly an on-demand local benchmark CLI; zero impact on interactive coding sessions. |
| **MicroVM Concurrency ($N=8$)** | Bounded `2`-slot default (hard ceiling `4`) | Host-wide `flock` semaphore in `~/.ardent/slots/` prevents Hypervisor thrashing across parallel agents. |
| **Split-Brain Grader Isolation** | Zero test-tampering or inode escapes | Unified diff parser + `os.OpenRoot` inode sanitizer rejects `*_test.*`, symlinks, FIFOs, devices, `.git/**`, `.github/workflows/**`, and `.env*` before applying to a fresh `.git`-free checkout graded inside `airlock run --airgap`. |
| **SSRF & DNS Rebinding Defense** | Loopback IP-pinned fail-closed | Local `ollama`/`mlx` dialers resolve DNS, assert every IP is `Unmap().IsLoopback()`, disable HTTP redirects, and ignore `HTTP_PROXY`. |
| **Biometric Friction & Redaction** | `0` prompts for local models; max `1` amortized BYO-key prompt | `locksmith get` is amortized once upfront and zeroized on exit; all DB rows and `tinmind` traces pass through `tinmind/pkg/redact`. |
| **Runaway Trial DoS Bounds** | Hard wall-clock timeout & `4 MiB` output cap | Per-trial `context.WithTimeout`, `4 MiB` stdout/stderr `cappedBuffer`, `2 MiB` patch cap, and `256 MiB` checkout cap. |
| **PPMS v1 / EPVP 1.0 Policy** | Fail-closed startup & schema enforcement | Embedded `policy.manifest.json`, `ardent policy manifest\|validate --stdin`, and `BONJOSKI_POLICY_ARDENT` runtime enforcement (`64 KiB` cap). |

## License

Apache License 2.0 — see [LICENSE](LICENSE).
