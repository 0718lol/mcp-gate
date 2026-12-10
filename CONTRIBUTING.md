# Contributing to `mcp-gate`

Contributions are very welcome—whether it's a new secret detector signature, a tool-poisoning test vector, a client config adapter, or a UI improvement!

## Local Development

```bash
# 1. Build the embedded Web Console
cd web && npm install && npm run build && cd ..

# 2. Run the full Rust workspace test suite
cargo test --workspace

# 3. Verify formatting & Clippy (zero warnings enforced)
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings

# 4. Try the interactive demo
cargo run -p gate-cli -- demo
```

## Architecture Overview

- `crates/gate-protocol` — JSON-RPC 2.0 framing, canonical SHA-256 tool fingerprinting, Tool Poisoning / Unicode smuggling scanner, token estimator.
- `crates/gate-redact` — Bidirectional secret redaction engine (regex signatures + contextual Shannon entropy).
- `crates/gate-policy` — YAML policy engine, path traversal/symlink normalization, sliding-window Loop Breaker.
- `crates/gate-recorder` — SQLite WAL Flight Recorder, TOFU Tool Pin registry, content-addressed Shadow Snapshots & Rollback.
- `crates/gate-server` — Localhost-only Axum HTTP/WS API with CSRF/DNS-rebinding protection and `rust-embed` static UI.
- `crates/gate-cli` — `mcp-gate` single binary (`wrap`, `proxy`, `demo`, `ui`, `init`, `unwrap`, `rollback`, `check`, `stats`, `bench`).
- `web/` — React + TypeScript embedded console.

## Code Standards

- `#![forbid(unsafe_code)]` is enabled workspace-wide.
- Every bug fix or security feature must include a regression unit or integration test.
- Never write diagnostic logs to `stdout` in `gate-cli`—always use `stderr` or `tracing`.
