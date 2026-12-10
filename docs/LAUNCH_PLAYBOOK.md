# Launch & GitHub Discoverability Playbook

This checklist turns `mcp-gate` from a clean repository into a discoverable, high-trust open-source project.

## 1. GitHub Repository Metadata (SEO)

* **Description**:
  > Zero-trust local firewall, bidirectional secret redactor, tool-poisoning detector, and flight recorder for AI Agents & MCP servers. Single Rust binary.
* **Topics** (add all in GitHub repo Settings → Topics):
  `mcp`, `model-context-protocol`, `ai-agents`, `ai-security`, `firewall`, `rust`, `devtools`, `secret-scanning`, `observability`, `claude-code`, `cursor`, `cli`
* **Social Preview Image**: Upload a crisp 1280×640 dark-mode screenshot of the `mcp-gate demo` console showing a live redaction badge + approval card.

## 2. Record a 25-Second Hero Demo GIF

Record a split-screen terminal + browser demo:
1. Left terminal: run `mcp-gate demo`.
2. Right browser: open the console URL, show:
   - `.env` path-traversal blocked (`DENY`),
   - Anthropic key + Postgres password automatically masked (`REDACTED`),
   - Tool Poisoning + Unicode smuggling caught in **Tool Integrity**,
   - Click **Rollback File** in **Time-Travel Snapshots**,
   - Click **Deny** with a custom reason on the live `run_command` approval card.

Embed the GIF at the top of `README.md` right below the tagline.

## 3. Launch Sequence (Pick Tue–Thu, 9:00 AM US Eastern)

1. **Hacker News (`Show HN`)**
   * **Title**: `Show HN: mcp-gate – Zero-trust local firewall, secret redactor, and flight recorder for MCP`
   * **First Comment**: Focus on engineering depth, not hype—explain the real problems (MCP Tool Rug-Pulls, invisible Unicode tag smuggling, symlink traversal bypasses, localhost DNS rebinding protection, zero-`stdout` corruption framing) and invite people to try `mcp-gate demo` in 15 seconds.
2. **Reddit**
   * `r/LocalLLaMA`, `r/ClaudeAI`, `r/rust`, `r/netsec` (tailor each post to that community's angle—security mechanics for `r/netsec`, Rust single-binary + `forbid(unsafe_code)` + microsecond benchmarks for `r/rust`).
3. **X (Twitter)**
   * Post the 25-second video clip directly (native video gets 5× reach over links), put the GitHub link in the first reply.
4. **Chinese Dev Communities**
   * V2EX (`分享创造` 节点), Linux.do, and submit self-nomination Issues to **阮一峰《科技爱好者周刊》** and **HelloGitHub**.
