# Changelog

All notable changes to `mcp-gate` are documented in this file.

## [0.1.0] - 2026-12-10

### Added
- **Zero-Trust MCP Firewall (`wrap` & `proxy`)**: Transparent `stdio` and Streamable HTTP JSON-RPC 2.0 interception with strict zero-`stdout` logging and concurrent non-blocking request handling.
- **1-Second Local Security Audit (`mcp-gate scan`)**: Read-only audit for Claude Desktop, Cursor, Claude Code, and Windsurf MCP configs detecting hardcoded plaintext secrets, unpinned `npx -y` supply-chain risks, overbroad filesystem roots, and cleartext HTTP endpoints.
- **MCP Tool Poisoning & Rug-Pull Defense**: Canonical key-order-independent SHA-256 TOFU tool fingerprinting plus heuristic & invisible Unicode/Bidi/Tag-block smuggling scanner.
- **Bidirectional Secret Redaction**: 14+ high-signal secret signatures, custom enterprise patterns (evaluated first), and contextual Shannon entropy fallback across outbound arguments and inbound tool results.
- **Path Normalization & Loop Breaker**: Lexical `..` resolution, `~/` expansion, `fs::canonicalize()` symlink bypass defense, and sliding-window identical-call loop breaking.
- **SQLite WAL Flight Recorder & Git-Free Time-Travel Snapshots**: Content-addressed shadow snapshots (`~/.mcp-gate/blobs/`), unified line-by-line diff preview, 1-click UI & CLI (`mcp-gate rollback`) restore, context-window token bloat telemetry, and `mcp-gate export` (`jsonl` / `csv`).
- **Embedded Localhost Web Console & OS Notifications**: Single-binary React/TypeScript UI (`rust-embed`) hardened against DNS rebinding (`Host`), CSRF (`Origin`), and unauthorized access (per-launch 256-bit Bearer token), paired with native macOS/Linux desktop notifications on live approval prompts.
- **15-Second Zero-Config Demo (`mcp-gate demo`)** and reproducible hot-path benchmark (`mcp-gate bench`).
- **Safe Client Wrapping (`mcp-gate init` / `mcp-gate unwrap`)** with automatic `.mcp-gate.bak` config backups.
