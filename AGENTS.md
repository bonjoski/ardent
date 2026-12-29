# `ardent` Agent Instructions & Architectural Invariants

- **Repository:** `bonjoski/ardent` (Apache License 2.0, 100% Local Single-Developer Safe Harbor)
- **Language:** Go 1.27+ (`CGO_ENABLED=0` pure Go via `modernc.org/sqlite`)

## Fail-Closed Security Invariants
1. **Default-Deny Grader Allowlist:** Never permit shell interpreters (`sh`, `bash`, `zsh`, `env`, etc.), path-prefixed binaries, or inline eval flags (`python3 -c`, `node -e`, `go test -exec`) in `grader.allowlisted_cmd`. Production grading runs inside `airlock run --airgap` (`WAN=DENY`) and fails closed if `airlock` is absent.
2. **Split-Brain Patch & Inode Isolation:** Never grade directly inside a candidate-writable workspace. Always sanitize candidate inodes with `os.OpenRoot` (`Lstat`), reject symlinks/FIFOs/devices/sockets/setuid, reject binary patches and git mode `120000`/`160000`, reject `.git/**`, `.github/workflows/**`, `.env*`, and protected test files unless `allow_test_edits: true` is explicitly set.
3. **Pre-Dial SSRF IP Pinning:** Local providers (`ollama`, `mlx`) must validate every resolved IP via `netip.Addr.Unmap().IsLoopback()`, disable HTTP redirects, and set `Transport.Proxy = nil`. Remote `openai-compat` endpoints must enforce HTTPS + TLS 1.3 PQC hybrid curves and block private/link-local/IMDS IPs.
4. **Secret Redaction & Zeroization:** Amortize `locksmith get` calls once upfront, pass loaded secrets as `extraSecrets` into `tinmind/pkg/redact` / `tinmind/pkg/trace`, and zeroize secret buffers before exit.
5. **Bounded Concurrency:** Enforce host-wide `flock` VM slot pooling (`default=2`, `hard ceiling=4`) and single-writer SQLite WAL (`SetMaxOpenConns(1)`).
6. **Commit & Signing:** Pass `go test -race -count=1 ./...` + `go vet ./...`, and follow universal pre-commit audit, commit-approval, and GPG signing rules in `~/.gemini/GEMINI.md`.
