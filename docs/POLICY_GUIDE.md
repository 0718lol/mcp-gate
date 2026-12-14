# Policy Authoring Guide

`mcp-gate` uses a declarative, first-match YAML policy engine (`mcp-gate.yaml`). You can start from any built-in preset (`balanced`, `strict`, `audit-only`) or pass your own file via `--config ./mcp-gate.yaml`.

## Quick Validation & Dry-Run Testing

Before deploying a custom policy, verify syntax and simulate decisions offline:

```bash
mcp-gate check --config ./mcp-gate.yaml --tool read_file --args '{"path":"./src/../../.env"}'
mcp-gate check --config ./mcp-gate.yaml --tool run_command --args '{"command":"rm -rf /"}'
```

## Schema Reference

### `security`

| Key | Values | Description |
| :--- | :--- | :--- |
| `tool_pinning` | `enforce` \| `warn` \| `off` | Fingerprints every tool's `(name, description, inputSchema)` with canonical SHA-256 on first sight (TOFU). Detects silent Rug-Pull mutations. |
| `prompt_injection_scan` | `enforce` \| `warn` \| `off` | Scans tool metadata for pseudo-XML prompt directives, stealth concealment instructions, credential harvesting cues, and invisible Unicode/Bidi smuggling. |
| `redact_secrets.outbound` | `true` \| `false` | Redacts detected secrets from tool call arguments before forwarding to upstream MCP servers. |
| `redact_secrets.inbound` | `true` \| `false` | Redacts detected secrets from tool outputs and JSON-RPC error payloads before returning them to the LLM client. |
| `redact_secrets.custom_patterns` | `[{ name, regex }]` | Custom enterprise token patterns evaluated **before** built-in heuristics. |
| `ssrf_guard.enabled` | `true` \| `false` | Enables recursive URL inspection for cloud metadata, loopback, private subnets, and obfuscated IPs. |
| `ssrf_guard.block_private_ips` | `true` \| `false` | Blocks `169.254.169.254`, `127.0.0.0/8`, RFC1918, ULA IPv6, and decimal/hex IPv4 literals. |
| `ssrf_guard.blocked_domains` | `["evil.com", ...]` | Optional domain blocklist (matches exact domain and subdomains). |
| `taint_tracking.enabled` | `true` \| `false` | Enables Lethal Trifecta session taint tracking (escalates egress/shell calls to `ask` once a session has touched both private data and untrusted external content). |

### `output_guard`

Prevents noisy MCP servers from blowing up your LLM context window by compacting oversized tool responses while preserving head and tail context:

```yaml
output_guard:
  enabled: true
  max_result_tokens: 8000
```

When a tool output exceeds `max_result_tokens`, `mcp-gate` archives the full **redacted** text to `~/.mcp-gate/blobs/<sha256>.txt`, compacts the response cleanly on UTF-8 boundaries, and tracks reclaimed `tokens_saved`.

### `loop_breaker`

Prevents runaway agents from burning tokens or repeating failed operations endlessly:

```yaml
loop_breaker:
  enabled: true
  max_identical_calls: 5
  window_seconds: 60
```

When an `allow` rule is matched more than `max_identical_calls` times with the exact same `(tool_name, canonical_args)` within `window_seconds`, `mcp-gate` escalates the call to `ask` (interactive approval).

### `rules` (First-Match Evaluation)

Rules are evaluated top-to-bottom. The first rule whose `match` block succeeds determines the action:

```yaml
rules:
  - name: block-production-db-writes
    match:
      tools: ["*sql*", "*postgres*", "*query*"]
      args_regex:
        query: "(?i)\\b(DROP|TRUNCATE|DELETE\\s+FROM|ALTER)\\b"
    action: ask
    timeout_seconds: 90
    reason: "Destructive SQL statement requires human approval."
```

* `match.tools`: Glob patterns matched against the MCP tool name (`*` matches anything).
* `match.args_any`: Map of argument key → list of glob patterns. Matches if **any** specified key matches **any** glob. Automatically applies **path normalization** (`file://` stripping, `~/` expansion, `..` collapse, and real symlink resolution via `canonicalize`).
* `match.args_regex`: Map of argument key → Rust regex. Matches if **all** specified keys match their regexes.
* `action`: `allow` | `ask` | `deny`.
* `snapshot`: `true` | `false` — captures a content-addressed shadow snapshot before execution for 1-click rollback.
