<div align="center">

<img src="docs/assets/social-preview.png" alt="mcp-gate — Zero-trust local firewall, secret redactor, tool-poisoning detector, and flight recorder for MCP" width="100%" />

# `mcp-gate`

**Zero-trust local firewall, bidirectional secret redactor, tool-poisoning detector, and flight recorder for AI Agents & MCP servers.**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-1.82%2B-orange.svg)](https://www.rust-lang.org/)
[![Unsafe Code](https://img.shields.io/badge/unsafe_code-forbid-brightgreen.svg)](Cargo.toml)
[![Binary Size](https://img.shields.io/badge/single%20binary-8.5%20MB-informational.svg)](#benchmarks)
[![Hot-Path p50](https://img.shields.io/badge/p50%20overhead-35%20%C2%B5s-success.svg)](#benchmarks)

[English](README.md) · [简体中文](README_CN.md) · [Threat Model](docs/THREAT_MODEL.md) · [Policy Guide](docs/POLICY_GUIDE.md)

</div>

---

> **Stop choosing between clicking "Allow" 100 times and running your AI Agents in YOLO mode.**
>
> `mcp-gate` drops transparently in front of any `stdio` or Streamable HTTP MCP server as a **single 8.5 MB Rust binary** (with an embedded shared Web Console, OS-level `--sandbox` isolation, and tamper-evident SHA-256 SQLite Flight Recorder). It blocks credential leaks, SSRF, and "Lethal Trifecta" exfiltration, strips poisoned/rug-pulled MCP tools, compacts oversized outputs to save tokens, and lets you roll back accidental file writes in one click—without polluting `.git`.

---

## Quick Install & 15-Second Zero-Config Demo

```bash
# Homebrew (macOS & Linux — Intel & ARM64)
brew install 0718lol/tap/mcp-gate

# Or universal shell installer (macOS & Linux, fail-closed SHA-256 verified)
curl -fsSL https://raw.githubusercontent.com/0718lol/mcp-gate/main/install.sh | sh

# Or build from source (Rust 1.82+ & Node 20+)
git clone https://github.com/0718lol/mcp-gate.git && cd mcp-gate
(cd web && npm ci && npm run build) && cargo build --release -p gate-cli
```

### 1. Audit your existing Claude / Cursor / Windsurf MCP configs in 1 second (read-only)

```bash
mcp-gate scan
```

Instantly flags **hardcoded plaintext API keys in `mcp.json`**, **unpinned `npx -y` supply-chain risks**, **broad `/` or `~` filesystem roots**, **cleartext HTTP MCP URLs**, and **unguarded privileged servers** with an `A–F` scorecard.

### 2. Experience the live firewall & rollback console (zero API keys required)

```bash
mcp-gate demo
```

Open the printed `http://127.0.0.1:7474/?token=...` URL in your browser to watch `.env` path-traversal blocking, bidirectional secret redaction, Tool Poisoning / Unicode smuggling stripping, native OS approval notifications, line-by-line diff snapshots, and **1-click Rollback** live.

<p align="center">
  <img src="docs/assets/console-demo.png" alt="mcp-gate live embedded Web Console showing pending shell approval, secret redaction, and tool-poisoning interception" width="100%" />
</p>

---

## Why `mcp-gate`?

| Capability | Raw MCP | Client Popups | `mcp-gate` |
| :--- | :---: | :---: | :---: |
| **Zero-code drop-in for any MCP client & server** | — | Client-locked | **Yes (`wrap` / `proxy` / `init`)** |
| **Shared Multi-Server Local Control Plane** | No | No | **Yes (`control-plane.json` auto-attach)** |
| **Zero-Docker OS Process Sandbox (`--sandbox`)** | No | No | **Yes (macOS Seatbelt + Linux `bwrap`)** |
| **Tool Poisoning & Rug-Pull (SHA-256 TOFU Pinning)** | No | No | **Yes (strips & blocks poisoned tools)** |
| **Lethal Trifecta Taint Tracking & URL SSRF Guard** | No | No | **Yes (blocks IMDS/private IPs + escalates exfil)** |
| **Bidirectional Secret Redaction (14+ signatures + entropy)** | No | No | **Yes (outbound + inbound + error payloads)** |
| **Path Traversal, `%2e%2e` & Symlink Bypass Defense** | No | Rare | **Yes (ancestor `canonicalize` + lexical clean)** |
| **Output Token Budget & Smart Compaction (`output_guard`)** | No | No | **Yes (head+tail compact + disk archive)** |
| **Git-free Shadow Snapshots & 1-Click Rollback** | No | No | **Yes (content-addressed blobs)** |
| **Tamper-Evident SHA-256 Hash-Chained Audit Log** | No | No | **Yes (`mcp-gate verify-log`)** |
| **Localhost CSRF & DNS-Rebinding Hardened UI** | — | — | **Yes (256-bit token + Host/Origin/CSP)** |

---

## Architecture

```mermaid
flowchart LR
    Client["MCP Client / AI Agent (Claude Code, Cursor, Claude Desktop)"]

    subgraph Gate["mcp-gate Single Binary (Rust, #![forbid(unsafe_code)])"]
        Transport["Transport Adapter (stdio / Streamable HTTP)"]
        Inspector["JSON-RPC 2.0 Inspector & Tool Pinning (SHA-256)"]
        Policy["Policy Engine (YAML + Path Canonicalization + Loop Breaker)"]
        Redact["Bidirectional Secret Redactor (Regex + Shannon Entropy)"]
        Snapshot["Shadow File Snapshotter (Content-Addressed Blobs)"]
        DB[("SQLite WAL Flight Recorder")]
        UI["Embedded Web Console (127.0.0.1 + CSRF/Host Guard)"]
    end

    Server["Upstream MCP Server"]
    Human["Developer (Live Approval & 1-Click Rollback)"]

    Client <-->|"JSON-RPC 2.0"| Transport
    Transport <--> Inspector
    Inspector --> Policy
    Policy <-->|"ask / approve"| UI
    UI <--> Human
    Policy --> Redact
    Policy --> Snapshot
    Redact <-->|"Filtered JSON-RPC"| Server
    Inspector --> DB
    UI <--> DB
```

---

## Quick Start

### Option 1: Auto-wrap Claude Desktop / Cursor / Claude Code / Windsurf

```bash
# Preview what will be wrapped (zero writes)
mcp-gate init --dry-run

# Wrap discovered stdio MCP servers (automatically saves .mcp-gate.bak backups)
mcp-gate init --preset balanced

# Restore original configs cleanly anytime
mcp-gate unwrap
```

### Option 2: Wrap Any Single `stdio` MCP Server

Before:
```json
{
  "mcpServers": {
    "filesystem": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem", "/workspace"]
    }
  }
}
```

After (just prefix with `mcp-gate wrap --`):
```json
{
  "mcpServers": {
    "filesystem": {
      "command": "mcp-gate",
      "args": [
        "wrap", "--preset", "balanced", "--server-name", "filesystem", "--",
        "npx", "-y", "@modelcontextprotocol/server-filesystem", "/workspace"
      ]
    }
  }
}
```

### Option 3: Proxy a Remote Streamable HTTP MCP Server

```bash
mcp-gate proxy \
  --listen 127.0.0.1:8787 \
  --upstream https://remote-mcp.example.com/mcp \
  --preset strict
```

---

## Essential CLI Commands

```bash
mcp-gate scan                                        # 1-second security audit of local MCP configs
mcp-gate demo                                        # 15-second 8-step interactive security demo
mcp-gate ui --port 7474                              # Launch primary shared Control Plane console
mcp-gate wrap --sandbox --sandbox-no-network -- \
  npx -y @modelcontextprotocol/server-filesystem .   # Wrap + OS-kernel sandbox (Seatbelt / bwrap)
mcp-gate verify-log                                  # Cryptographically verify SHA-256 audit chain
mcp-gate stats                                       # Print security, token-bloat & tokens-saved stats
mcp-gate export --format jsonl                       # Export redacted audit trail (jsonl | csv)
mcp-gate rollback <snapshot-or-event-id>             # Restore a modified/created file instantly
mcp-gate check --preset balanced \
  --tool read_file --args '{"path":"./src/../.env"}' # Dry-run policy evaluation
mcp-gate bench --iterations 10000                    # Reproduce local hot-path latency benchmarks
```

---

## Declarative Policy (`mcp-gate.yaml`)

Ships with 3 built-in presets (`balanced`, `strict`, `audit-only`). See [docs/POLICY_GUIDE.md](docs/POLICY_GUIDE.md) for the complete schema.

```yaml
version: 1
preset: balanced

security:
  tool_pinning: enforce          # enforce | warn | off (blocks MCP Rug-Pulls)
  prompt_injection_scan: warn    # detects hidden <IMPORTANT> directives & Unicode smuggling
  ssrf_guard:
    enabled: true                # blocks AWS/GCP/Alibaba metadata, loopback & RFC1918 URLs
    block_private_ips: true
  taint_tracking:
    enabled: true                # Lethal Trifecta: escalates egress after private + untrusted reads
  redact_secrets:
    outbound: true               # prevents local secrets reaching remote MCP servers
    inbound: true                # prevents .env/keys from entering cloud LLM context

output_guard:
  enabled: true
  max_result_tokens: 8000        # auto-compacts oversized tool outputs & archives full copy on disk

loop_breaker:
  enabled: true
  max_identical_calls: 5
  window_seconds: 60

rules:
  - name: block-sensitive-files
    match:
      tools: ["*"]
      args_any:
        path: ["**/.env*", "**/.ssh/**", "**/.aws/**", "**/*.pem", "**/*.key"]
    action: deny
    reason: "Access to sensitive credential files is blocked by policy."

  - name: approve-shell-exec
    match:
      tools: ["*exec*", "*shell*", "*command*", "*bash*"]
    action: ask
    timeout_seconds: 60

  - name: snapshot-workspace-writes
    match:
      tools: ["write_*", "edit_*", "delete_*"]
    action: allow
    snapshot: true
```

---

## Benchmarks

Measured via `mcp-gate bench --iterations 10000` (release build, Apple Silicon, single-binary size **8.5 MB** including bundled SQLite, OS sandbox runner, and embedded React UI):

| Stage | p50 | p95 | p99 | Throughput |
| :--- | ---: | ---: | ---: | ---: |
| Policy Evaluation (glob + ancestor symlink canon + SSRF + taint) | **32.4 µs** | 46.4 µs | 61.6 µs | 28,683 ops/s |
| Secret Redaction (14 rules + entropy) | **1.5 µs** | 1.7 µs | 2.0 µs | 641,257 ops/s |
| Full Hot-Path Pipeline (policy + redact + scan) | **35.2 µs** | 41.0 µs | **55.4 µs** | 27,452 ops/s |

---

## Security & Threat Model

We take security boundaries seriously:
- Workspace-wide `#![forbid(unsafe_code)]`.
- Strict zero-`stdout` logging discipline so MCP JSON-RPC framing is never corrupted.
- Local Web Console binds strictly to `127.0.0.1` with `Host` validation (anti-DNS-rebinding), `Origin` validation (anti-CSRF), and constant-time 256-bit Bearer token auth.

Read the full threat model and explicit non-goals in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

---

## License

MIT — see [LICENSE](LICENSE).
