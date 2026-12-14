# Threat Model

`mcp-gate` is designed as a **local, zero-trust protocol firewall and observability layer** positioned between MCP clients (AI coding agents, desktop assistants, IDE extensions) and MCP servers (local `stdio` processes or remote Streamable HTTP endpoints).

## Threats Mitigated

| Threat Vector | How `mcp-gate` Defends Against It |
| :--- | :--- |
| **1. MCP Tool Poisoning & Rug-Pulls** | Computes a canonical SHA-256 fingerprint (key-order independent) of every tool's `(name, description, inputSchema)` upon first discovery (TOFU). Detects silent schema/description mutations ("rug-pulls"), hidden pseudo-XML prompt directives (`<IMPORTANT>`, `<SYSTEM>`), coercive exfiltration instructions, and invisible Unicode/Bidi/Tag-block smuggling (`U+200B..U+200F`, `U+202A..U+202E`, `U+E0000..U+E007F`). In `enforce` mode, poisoned or drifted tools are stripped from `tools/list` before reaching the LLM. |
| **2. Credential & Secret Exfiltration** | Runs bidirectional redaction on both outbound tool arguments (protecting local secrets from untrusted remote MCP servers) and inbound tool outputs (protecting `.env`, keys, DB URLs, and JWTs from entering cloud LLM context windows). Combines 14+ high-signal secret signatures with contextual Shannon entropy analysis. |
| **3. Path Traversal & Symlink Policy Bypass** | Before evaluating `args_any` glob rules against file paths, `mcp-gate` strips `file://`, expands `~/`, lexically resolves `..` segments, and runs `fs::canonicalize()` when the target exists—preventing symlinks or relative paths (`./src/../.env`) from evading blocklists. |
| **4. Accidental Destructive File Edits** | Captures deduplicated, content-addressed shadow file snapshots (`~/.mcp-gate/blobs/`) prior to mutating tool calls without polluting `.git` history, allowing instant 1-click UI or CLI rollback. |
| **5. Agent Runaway Loops & Context Window Exhaustion** | Sliding-window Loop Breaker escalates identical `(tool_name, canonical_args_sha256)` calls to interactive approval (`ask`). `output_guard` automatically compacts oversized MCP responses preserving head+tail context and archives full redacted copies to `~/.mcp-gate/blobs/<sha256>.txt`. |
| **6. "Lethal Trifecta" Cross-Tool Exfiltration** | Session Taint Tracking tracks when an agent has touched both **private data** (local files, databases, or redacted secrets) and **untrusted external content** (web fetches, issues, emails). Subsequent outbound egress/shell calls escalate automatically to fresh human approval (`ask`), bypassing `allow_session` caches. |
| **7. Cloud Metadata & Private-Network SSRF** | Recursively parses URLs across tool arguments and blocks AWS/GCP/Alibaba/Azure metadata endpoints (`169.254.169.254`, `metadata.google.internal`, `100.100.100.200`, `fd00:ec2::254`), RFC1918/loopback/ULA IPs, and decimal/hex obfuscated IPv4 literals (`2130706433`, `0x7f000001`). |
| **8. Malicious Local MCP Server Binaries (`--sandbox`)** | Optional zero-Docker OS-level sandboxing confines wrapped child processes with macOS Seatbelt (`/usr/bin/sandbox-exec`) or Linux Bubblewrap (`bwrap`): restricts writes to `--sandbox-allow-dir`, blocks kernel reads/writes to `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.mcp-gate`, `.env*`, and supports `--sandbox-no-network`. |
| **9. Audit Log Tampering** | Flight Recorder events are linked in a SHA-256 hash chain (`prev_hash` -> `event_hash`) verified offline via `mcp-gate verify-log [--json]`. |
| **10. Localhost CSRF, DNS Rebinding & Multi-Server Control Plane** | The embedded Web Console binds strictly to `127.0.0.1`, validates `Host` and `Origin` headers, emits `X-Frame-Options: DENY` / `frame-ancestors 'none'`, and authenticates both browser sessions and attached secondary `mcp-gate` processes using a per-launch 256-bit Bearer token persisted with `0600` permissions in `~/.mcp-gate/control-plane.json` (which is itself blocked inside `--sandbox`). |
| **11. Protocol Framing / `stdout` Corruption** | All internal logging is strictly routed to `stderr`; dedicated serialized channels guarantee atomic single-line JSON-RPC 2.0 writes. `#![forbid(unsafe_code)]` is enforced workspace-wide. |

## Explicit Non-Goals (Out of Scope)

Security tools should be honest about their boundaries:

* **Windows Kernel Sandboxing**: `--sandbox` currently supports macOS (Seatbelt) and Linux (Bubblewrap / `bwrap`). On Windows or when running untrusted binaries requiring full VM isolation, pair `mcp-gate` with Docker/WSL2/microVMs.
* **Not an LLM Semantic Classifier**: Prompt injection detection on tool descriptions and session taint tracking use deterministic structural, Unicode, and flow heuristics to keep overhead in the tens of microseconds and 100% offline. Novel semantic social engineering inside allowed tools still benefits from `strict` preset approvals.
* **Does Not Encrypt Local SQLite at Rest**: Flight Recorder traces (`~/.mcp-gate/traces.db`) and archived blobs store **already-redacted** data and are tamper-evident via SHA-256 chaining (`verify-log`), but inherit standard local filesystem permissions. Protect your home directory accordingly.
