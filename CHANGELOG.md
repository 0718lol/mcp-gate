# Changelog

All notable changes to `mcp-gate` are documented in this file.

## [0.2.1] - 2026-12-27

### Added
- **Native Linux ARM64 (`aarch64-unknown-linux-gnu`) Release Binary**: Added `ubuntu-24.04-arm` to the Release workflow and `Linux-aarch64`/`Linux-arm64` auto-detection to `install.sh`.
- **Official Homebrew Tap**: Install on macOS and Linux via `brew install 0718lol/tap/mcp-gate`.

### Security & Packaging
- **Fail-Closed `install.sh` Checksum Verification**: Abort installation if `SHA256SUMS.txt` cannot be fetched, if the archive entry is missing, or if neither `shasum` nor `sha256sum` is available (requires explicit `MCP_GATE_SKIP_VERIFY=1` to bypass).
- **Exact Checksum Matching & LF Normalization**: Match exact archive filenames in `SHA256SUMS.txt` and strip Windows `\r` line endings during release packaging.

## [0.2.0] - 2026-12-14

### Added
- **Shared Local Control Plane (`control-plane.json` auto-attach)**: Multiple `mcp-gate wrap` and `mcp-gate proxy` instances launched by Claude Desktop, Cursor, Claude Code, or Windsurf now automatically discover and attach to a single primary local console (e.g. `127.0.0.1:7474`) with `0600` token persistence. Live events and cross-process human approvals all funnel into one browser tab instead of spawning N random ports (pass `--standalone-ui` to opt out).
- **Zero-Docker OS-Level Child Process Sandbox (`--sandbox`)**: Confine wrapped upstream MCP server binaries at the OS kernel level using native macOS `/usr/bin/sandbox-exec` (Seatbelt) and Linux `bwrap` (Bubblewrap). Restricts filesystem writes to `--sandbox-allow-dir` (defaulting to current working directory), blocks access to host credential stores (`~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.mcp-gate`, `.env*`, Keychains), and supports `--sandbox-no-network`.
- **Session Taint Tracking ("Lethal Trifecta" Defense)**: Tracks per-session exposure to private data (local reads, DB queries, or redacted secret outputs) and untrusted external content (web fetch/search/email/issues). When both are present in the same session, any subsequent egress or shell tool call automatically escalates from `allow` to interactive human approval (`ask`) with a `Lethal Trifecta` alert badge (and cannot be bypassed by session-allow caching).
- **URL SSRF Guard (`security.ssrf_guard`)**: Recursively inspects URL arguments to block AWS/GCP/Alibaba/Azure cloud metadata endpoints (`169.254.169.254`, `metadata.google.internal`, `100.100.100.200`, `fd00:ec2::254`), loopback, RFC1918/link-local/ULA subnets, decimal/hex obfuscated IPv4 literals (e.g. `2130706433`, `0x7f000001`), and configurable `blocked_domains`.
- **Tamper-Evident SHA-256 Hash-Chained Audit Log (`mcp-gate verify-log`)**: Every Flight Recorder event links to `prev_hash` (`GENESIS` -> `SHA-256`), with automatic `ALTER TABLE` migration for `v0.1.x` databases, console receipt badges, and offline cryptographic verification (`mcp-gate verify-log [--json]`).
- **Output Token Budget & Smart Compaction (`output_guard`)**: Automatically compacts oversized MCP tool responses exceeding `max_result_tokens` (preserving UTF-8 char-safe head + tail context), archives the full redacted output to `~/.mcp-gate/blobs/<sha256>.txt`, and tracks reclaimed `tokens_saved` across CLI `stats` and the embedded Web Console.
- **Upgraded 8-Step Interactive Demo (`mcp-gate demo`)**: Now demonstrates SSRF cloud-metadata blocking, 58 KB oversized log compaction, and live Lethal Trifecta escalation in addition to secret redaction, `.env` traversal blocking, tool poisoning, and 1-click rollback.

## [0.1.1] - 2026-12-11

### Security & Bug Fixes
- **Block direct `tools/call` on flagged tools**: Previously, poisoned or rug-pulled tools were stripped from `tools/list` but could still be invoked if an agent guessed or memorized the tool name. Direct calls to `poisoned`/`drifted` tools now short-circuit with `-32004`.
- **Fix Re-Trust Pin SHA-256 promotion**: Persist `pending_sha256` on tool drift (with automatic `ALTER TABLE` migration) so clicking **Re-Trust Pin** atomically promotes the new SHA-256 fingerprint instead of re-flagging on the next `tools/list`.
- **Close symlinked-parent-directory bypass**: Resolve symlinks via deepest existing ancestor directory (`canonicalize_with_ancestor`) so writes to not-yet-created files inside symlinked folders (e.g. `./harmless_dir/authorized_keys -> ~/.ssh/authorized_keys`) are caught.
- **Percent-decode `file://` URIs**: Decode `%2e%2e` and `%2f` sequences before path glob matching and expand sensitive-file presets to cover `filepath`, `target`, `source`, and `destination` argument keys.
- **Redact secrets in upstream JSON-RPC error responses**: Apply inbound secret redaction to `resp.error.message` and `resp.error.data` before forwarding errors to LLM clients (not only in SQLite audit logs).
- **Harden Streamable HTTP proxy (`mcp-gate proxy`)**: Add connect/request timeouts, preserve `Accept`, `Authorization`, `Mcp-Session-Id`, and `Mcp-Protocol-Version` headers bidirectionally (including notifications), and handle empty `202 Accepted` responses cleanly.
- **Fix stdio shutdown race (`mcp-gate wrap`)**: Drain in-flight spawned request tasks via `JoinSet` before closing upstream stdin, and return `-32010` (`UPSTREAM_ERROR`) if the child server exits unexpectedly.
- **Add anti-clickjacking headers on embedded Web Console**: Emit `X-Frame-Options: DENY`, `Content-Security-Policy: frame-ancestors 'none'`, `X-Content-Type-Options: nosniff`, and `Referrer-Policy: no-referrer`.
- **UTF-8 safe blob previews, SQL LIKE escaping & RFC 4180 CSV export**: Prevent multi-byte UTF-8 truncation errors in snapshot previews, escape `%`/`_`/`\` in SQLite event search, and escape quotes/commas/spreadsheet formulas in `mcp-gate export --format csv`.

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
