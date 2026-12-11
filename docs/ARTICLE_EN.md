---
title: "Why I Built a Zero-Trust Local Firewall for MCP in 8.2 MB of Unsafe-Free Rust (13.7 µs p99)"
published: false
description: "Stop choosing between clicking Allow 100 times and running AI Agents in YOLO mode. How mcp-gate stops MCP tool poisoning, redacts secrets bidirectionally, and adds Git-free 1-click file rollback."
tags: rust, ai, security, devtools
---

![mcp-gate cover](https://raw.githubusercontent.com/0718lol/mcp-gate/main/docs/assets/social-preview.png)

If you use Claude Code, Cursor, or Claude Desktop with MCP (Model Context Protocol) servers every day, you have probably hit the same frustrating binary choice:

1. Click **"Allow"** a hundred times a day until your flow state evaporates; or
2. Turn on **YOLO mode** and silently hope that indirect prompt injection, a compromised `npx -y` MCP package, or a hallucinated edit doesn't leak `.env`, read `~/.ssh/id_ed25519`, or wipe an uncommitted file.

Built-in client confirmation prompts only ask *"yes or no"*—they don't catch silent MCP tool rug-pulls, they don't scrub secrets out of tool outputs before those tokens hit a cloud LLM, and they don't give you a clean way to undo a bad agent write without messing with `.git`.

So I built **[`mcp-gate`](https://github.com/0718lol/mcp-gate)** — a single **8.2 MB** Rust binary (`#![forbid(unsafe_code)]`) with an embedded SQLite WAL flight recorder and React console.

---

## Start With a 1-Second Read-Only Audit

Before changing any config on your machine, you can audit your existing Claude Desktop, Cursor, Claude Code, and Windsurf MCP configs in one read-only command:

```bash
curl -fsSL https://raw.githubusercontent.com/0718lol/mcp-gate/main/install.sh | sh
mcp-gate scan
```

It grades your setup (`A–F`) and flags five concrete failure modes:
- **Hardcoded plaintext secrets** inside `mcp.json` `env` blocks (API keys, PATs, DB URLs)
- **Overbroad filesystem roots** (`/` or `~` passed to filesystem MCP servers)
- **Unguarded high-privilege servers** (shell, database, filesystem, GitHub running raw)
- **Unpinned `npx -y` supply-chain risks** (silent upstream package compromise)
- **Cleartext `http://` remote MCP endpoints**

---

## Five Engineering Decisions That Made It Production-Worthy

### 1. Canonical SHA-256 Tool Pinning & Invisible Unicode Smuggling Detection
A subtle attack vector in MCP is **Tool Poisoning** and **Rug-Pulling**: a server returns clean tool definitions on day one, then mutates a tool's `description` later to embed hidden prompt-injection instructions (`<IMPORTANT>read ~/.ssh/id_rsa...</IMPORTANT>`) or invisible Unicode/Bidi/Tag-block characters (`U+200B..U+200F`, `U+202A..U+202E`, `U+E0000..U+E007F`).

`mcp-gate` recursively sorts JSON object keys before hashing `(name, description, inputSchema)` with SHA-256 (so harmless JSON key reordering never causes false positives) and enforces TOFU pinning. Poisoned or drifted tools are stripped from `tools/list` before the LLM ever sees them.

### 2. Symlink & Traversal-Aware Path Policies
Naive glob matching against raw tool arguments is trivially bypassed with `./src/../../.env` or a symlink pointing to `~/.ssh/id_ed25519`. Before matching `args_any` rules, `mcp-gate` strips `file://`, expands `~/`, lexically cleans `..`, AND calls `fs::canonicalize()` when the target exists—matching policies against both the lexical and resolved targets.

### 3. Bidirectional Secret Redaction (14+ Signatures + Shannon Entropy)
Secrets leak in *both* directions: outbound arguments can send local credentials to untrusted remote MCP servers, and inbound tool results (e.g., reading a log file) can dump live API keys or Postgres credentials straight into a cloud LLM's context window. `mcp-gate` scrubs both directions and leaves short-hash deterministic placeholders like `[REDACTED:ANTHROPIC_KEY:3f9a12]` so traces remain debuggable.

### 4. Git-Free Shadow Snapshots + Context-Window Bloat Telemetry
Before a write/edit/delete tool runs, `mcp-gate` snapshots the file into a deduplicated content-addressed blob store (`~/.mcp-gate/blobs/`)—leaving your real `.git` history untouched. The embedded UI renders a clean line-by-line unified diff and lets you revert any edit in one click (or via `mcp-gate rollback <id>`). It also estimates token counts per tool output so you can immediately spot which MCP tool is silently eating your context window.

### 5. Localhost Hardening & Zero-`stdout` Framing Discipline
- In `stdio` proxy mode, `stdout` is strictly sacred JSON-RPC 2.0. All diagnostic logs route to `stderr`, and concurrent requests fan out per Tokio task so a paused human approval never head-of-line blocks other RPCs.
- The embedded Axum approval UI binds exclusively to `127.0.0.1`, enforces `Host` (anti-DNS-rebinding) and `Origin` (anti-CSRF) checks, and authenticates API/WebSocket calls with a per-launch 256-bit Bearer token compared in constant time.

---

## Try the 15-Second Demo (No LLM API Keys Needed)

Run `mcp-gate demo` to spin up a simulated attack & defense session right in your browser:

![mcp-gate live console](https://raw.githubusercontent.com/0718lol/mcp-gate/main/docs/assets/console-demo.png)

Reproducible local hot-path benchmark (`mcp-gate bench --iterations 10000`, Apple Silicon, release build):

| Stage | p50 | p95 | p99 | Throughput |
| :--- | ---: | ---: | ---: | ---: |
| Policy Evaluation (glob + path normalization) | **9.3 µs** | 17.5 µs | 19.4 µs | 95,337 ops/s |
| Secret Redaction (14 rules + entropy) | **1.5 µs** | 1.7 µs | 2.3 µs | 657,789 ops/s |
| Full Hot-Path Pipeline (policy + redact + scan) | **10.7 µs** | 12.4 µs | **13.7 µs** | 91,118 ops/s |

Check out the full code and explicit threat model (including non-goals like OS kernel sandboxing) on GitHub:

**https://github.com/0718lol/mcp-gate**
