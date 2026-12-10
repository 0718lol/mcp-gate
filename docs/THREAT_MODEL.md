# Threat Model

`mcp-gate` is designed as a **local, zero-trust protocol firewall and observability layer** positioned between MCP clients (AI coding agents, desktop assistants, IDE extensions) and MCP servers (local `stdio` processes or remote Streamable HTTP endpoints).

## Threats Mitigated

| Threat Vector | How `mcp-gate` Defends Against It |
| :--- | :--- |
| **1. MCP Tool Poisoning & Rug-Pulls** | Computes a canonical SHA-256 fingerprint (key-order independent) of every tool's `(name, description, inputSchema)` upon first discovery (TOFU). Detects silent schema/description mutations ("rug-pulls"), hidden pseudo-XML prompt directives (`<IMPORTANT>`, `<SYSTEM>`), coercive exfiltration instructions, and invisible Unicode/Bidi/Tag-block smuggling (`U+200B..U+200F`, `U+202A..U+202E`, `U+E0000..U+E007F`). In `enforce` mode, poisoned or drifted tools are stripped from `tools/list` before reaching the LLM. |
| **2. Credential & Secret Exfiltration** | Runs bidirectional redaction on both outbound tool arguments (protecting local secrets from untrusted remote MCP servers) and inbound tool outputs (protecting `.env`, keys, DB URLs, and JWTs from entering cloud LLM context windows). Combines 14+ high-signal secret signatures with contextual Shannon entropy analysis. |
| **3. Path Traversal & Symlink Policy Bypass** | Before evaluating `args_any` glob rules against file paths, `mcp-gate` strips `file://`, expands `~/`, lexically resolves `..` segments, and runs `fs::canonicalize()` when the target exists—preventing symlinks or relative paths (`./src/../.env`) from evading blocklists. |
| **4. Accidental Destructive File Edits** | Captures deduplicated, content-addressed shadow file snapshots (`~/.mcp-gate/blobs/`) prior to mutating tool calls without polluting `.git` history, allowing instant 1-click UI or CLI rollback. |
| **5. Agent Runaway Loops / Token Burn** | Sliding-window Loop Breaker tracks identical `(tool_name, canonical_args_sha256)` calls and escalates repeated invocations to interactive human approval (`ask`). |
| **6. Localhost CSRF & DNS Rebinding** | The embedded Web Console binds strictly to `127.0.0.1`, validates `Host` and `Origin` headers on every request, and requires a per-launch 256-bit cryptographically random Bearer token compared in constant time. The browser strips `?token=` from `window.history` immediately on load. |
| **7. Protocol Framing / `stdout` Corruption** | All internal logging is strictly routed to `stderr`; dedicated serialized channels guarantee atomic single-line JSON-RPC 2.0 writes. `#![forbid(unsafe_code)]` is enforced workspace-wide. |

## Explicit Non-Goals (Out of Scope)

Security tools should be honest about their boundaries:

* **Not an OS/Kernel Sandbox**: `mcp-gate` inspects MCP JSON-RPC traffic; it does **not** confine an already-malicious local MCP server binary at the OS syscall level. If an upstream local MCP server itself is malicious and ignores MCP requests to open `~/.ssh/id_rsa` directly in the background, pair `mcp-gate` with OS-level sandboxing (Docker, macOS `sandbox-exec`, Linux namespaces/Firecracker).
* **Not an LLM Semantic Classifier**: Prompt injection detection on tool descriptions uses deterministic structural, Unicode, and heuristic rules to keep latency sub-millisecond and offline-first. Novel semantic social engineering inside untrusted web pages fetched by a legitimate browser tool requires defense-in-depth (e.g., `strict` preset requiring approval for write/exfil tools).
* **Does Not Encrypt Local SQLite at Rest**: Flight Recorder traces (`~/.mcp-gate/traces.db`) store **already-redacted** arguments and results, but inherit standard local filesystem permissions. Protect your home directory accordingly.
