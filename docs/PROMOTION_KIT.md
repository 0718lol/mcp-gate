# `mcp-gate` 全渠道宣传引爆物料包（可直接复制发布）

> **仓库地址**：`https://github.com/0718lol/mcp-gate`  
> **核心卖点钩子**：  
> 1. 一秒本地只读体检：`mcp-gate scan`（直接揪出本机 Cursor / Claude `mcp.json` 里的明文密钥和未锁版 `npx -y` 供应链风险）  
> 2. 15 秒零 API Key 攻防演示：`mcp-gate demo`（无需配置模型 Key，亲眼体验拦截/脱敏/工具投毒剥离/一行 Diff 回滚）  
> 3. 硬核工程数据：**8.2 MB 单文件 Rust 二进制**、`#![forbid(unsafe_code)]`、完整热路径 **p99 = 13.7 µs**（~91k ops/s）

---

## 1. Hacker News (`Show HN`) — 最高含金量首发阵地

* **最佳发布时间**：北京时间周二～周四 21:00–22:30（美东上午 9:00–10:30）
* **Title**（严格控制在 80 字符内，直白硬核）：
  ```text
  Show HN: mcp-gate – Zero-trust local firewall, secret redactor & flight recorder for MCP
  ```
* **URL**：`https://github.com/0718lol/mcp-gate`
* **First Comment（发帖后 1 分钟内自己抢一楼，HN 最看重作者的工程细节复盘）**：
  ```text
  Hi HN, I built mcp-gate because running local MCP servers with coding agents currently forces an uncomfortable binary choice: either click "Allow" a hundred times a day, or turn on YOLO mode and hope a prompt injection or rogue MCP server doesn't read ~/.ssh, leak .env into a cloud LLM context, or run something destructive.

  mcp-gate is a single ~8.2 MB Rust binary (`#![forbid(unsafe_code)]`) with an embedded React console and SQLite WAL flight recorder that drops transparently in front of any stdio or Streamable HTTP MCP server (`mcp-gate wrap -- <cmd>`).

  A few engineering details that I think are worth sharing:

  1. **MCP Tool Poisoning & Rug-Pull defense (TOFU pinning)**: On `tools/list`, mcp-gate computes a key-order-independent canonical SHA-256 fingerprint of `(name, description, inputSchema)`. If an upstream server silently mutates a tool definition later, or embeds hidden prompt directives (`<IMPORTANT>`, concealment cues) or invisible Unicode/Bidi/Tag-block characters (`U+200B..U+200F`, `U+E0000..U+E007F`), it strips those tools before the agent ever sees them.
  2. **Symlink & traversal-aware path matching**: Before evaluating glob rules like `**/.env*` or `**/.ssh/**`, paths are cleaned lexically AND resolved with `fs::canonicalize()` when present so relative paths (`./src/../../.env`) or symlinks can't bypass blocklists.
  3. **Bidirectional secret redaction**: Scans both outbound arguments (protecting local keys from remote MCP servers) and inbound tool outputs (protecting `.env`/DB URLs/JWTs from entering cloud LLM context) using 14+ signatures + contextual Shannon entropy.
  4. **Git-free shadow snapshots & 1-click rollback**: Captures content-addressed blobs before mutating file writes (`~/.mcp-gate/blobs/`) so you can inspect a line-by-line diff and revert bad agent edits without polluting `.git`.
  5. **Localhost hardening**: The embedded approval UI binds strictly to `127.0.0.1`, enforces `Host` (anti-DNS-rebinding) and `Origin` (anti-CSRF) checks, and uses a per-launch 256-bit Bearer token stripped from `window.history` on load.
  6. **Zero stdout corruption & sub-20µs overhead**: All logs go strictly to `stderr`; concurrent stdio requests are fanned out per-task so a paused approval never head-of-line blocks other RPCs. Full hot-path benchmark (policy + secret redaction + poisoning scan) runs at ~13.7 µs p99 on Apple Silicon.

  You can audit your existing Claude Desktop / Cursor / Claude Code / Windsurf MCP configs read-only in 1 second with `mcp-gate scan`, or try the full attack/defense workflow without any API keys via `mcp-gate demo`.

  I also wrote an explicit threat model (including non-goals like OS-level kernel sandboxing) in `docs/THREAT_MODEL.md`. Would love harsh feedback from security folks and MCP power users!
  ```

---

## 2. Reddit 精准垂直板块（3 篇差异化内容，切忌复制粘贴）

### 2.1 `r/LocalLLaMA` & `r/ClaudeAI`（主打痛点 + 1 秒体检）
* **Title**：`I built a single-binary local firewall & time-travel rollback recorder for MCP servers (audit your Cursor/Claude mcp.json in 1 second)`
* **Body**：
  ```markdown
  If you're running Claude Code, Cursor, or Claude Desktop with MCP servers, you've probably noticed two big gaps:
  1. `mcp.json` configs often end up with plaintext API keys, unpinned `npx -y` supply-chain risks, and broad filesystem access.
  2. Once an agent starts calling tools, there's no easy way to strip leaked secrets from tool outputs, catch MCP Tool Poisoning / Rug-Pulls, see which MCP tool is bloating your context window tokens, or undo a bad file edit cleanly.

  So I built **mcp-gate** (MIT, single 8.2 MB Rust binary with embedded Web UI):
  - `mcp-gate scan` — read-only 1-second audit of your local Claude/Cursor/Windsurf configs (flags hardcoded secrets, unpinned `npx`, broad `/` roots, cleartext HTTP).
  - `mcp-gate demo` — 15-second interactive simulation (no API keys needed) showing `.env` traversal blocking, secret redaction, Tool Poisoning stripping, live browser approval + native OS notification, and 1-click file rollback.
  - `mcp-gate init --preset balanced` — safely wraps your existing configs (auto-backups to `.mcp-gate.bak`, `mcp-gate unwrap` restores cleanly).

  Repo: https://github.com/0718lol/mcp-gate

  Happy to hear what rules, secret detectors, or MCP clients you want supported next!
  ```

### 2.2 `r/rust`（主打 Rust 工程美学、零 unsafe、单二进制内嵌前端、微秒级压测）
* **Title**：`mcp-gate: An 8.2 MB zero-unsafe Rust single-binary firewall & flight recorder for MCP (13.7 µs p99 hot path)`
* **Body**：
  ```markdown
  Built a 6-crate Rust workspace (`#![forbid(unsafe_code)]`) for securing local AI Agent / MCP JSON-RPC traffic:
  - `gate-protocol`: newline-delimited JSON-RPC 2.0 framing (strict zero-`stdout` logging), canonical key-sorted SHA-256 tool fingerprinting, Unicode/bidi tag-smuggling scanner.
  - `gate-redact`: 14+ secret regexes + contextual Shannon entropy redactor (~1.5 µs p50).
  - `gate-policy`: YAML glob/regex rules + `fs::canonicalize()` symlink bypass defense + sliding-window loop breaker (~9.3 µs p50).
  - `gate-recorder`: bundled SQLite WAL flight recorder + content-addressed shadow file snapshots.
  - `gate-server`: `axum` + `rust-embed` (entire React/TS console baked into the 8.2 MB release binary) with `Host` anti-DNS-rebinding, `Origin` anti-CSRF, and constant-time 256-bit Bearer token auth.

  Reproducible local benchmark via `mcp-gate bench --iterations 10000` clocks **13.7 µs p99** (~91k ops/s) across the full hot path.

  Source: https://github.com/0718lol/mcp-gate
  Would love code review / Clippy / architecture feedback from fellow Rustaceans!
  ```

---

## 3. X (Twitter) 高完播率首发 Thread（配 25 秒演示视频）

* **Tweet 1（强钩子 + 原生视频，链接放评论区避免降权）**：
  > Running AI coding agents with MCP servers right now is a choice between clicking "Allow" 100 times or going full YOLO mode.
  >
  > So I built `mcp-gate` — an 8.2 MB single-binary Rust firewall, bidirectional secret redactor & time-travel flight recorder for MCP.
  >
  > Watch it stop `.env` traversal, strip a poisoned tool, mask leaked keys, and roll back a broken file in 1 click 👇
  > *(附 25 秒 `mcp-gate demo` 录屏)*

* **Tweet 2（病毒式 1 秒自查钩子）**：
  > Before changing anything, run ONE read-only command on your laptop:
  >
  > `mcp-gate scan`
  >
  > It audits Claude Desktop, Cursor, Claude Code & Windsurf configs in 1 second—flagging hardcoded plaintext API keys in `mcp.json`, unpinned `npx -y` rug-pull risks, and broad filesystem roots.

* **Tweet 3（硬核安全亮点）**：
  > Most proxies only log JSON. `mcp-gate` defends real MCP attack vectors:
  > • SHA-256 TOFU Tool Pinning (catches silent Rug-Pulls)
  > • Invisible Unicode/Bidi smuggling scanner in tool descriptions
  > • Symlink + `../` canonicalization
  > • Sliding-window Loop Breaker
  > • Localhost CSRF & DNS-rebinding protection

* **Tweet 4（开源链接 + 15 秒零配置试玩）**：
  > 100% open source (MIT), `#![forbid(unsafe_code)]`, 13.7 µs p99 hot-path overhead, zero external DBs (SQLite WAL + React UI embedded in one binary).
  >
  > Try the 15-second demo (no LLM API keys needed):
  > `mcp-gate demo`
  >
  > Star / fork / roast my code here:
  > https://github.com/0718lol/mcp-gate

---

## 4. 中文开发者社区（V2EX `分享创造` / Linux.do）

* **标题**：`开源了一个单文件 Rust 写的 MCP 零信任本地防火墙与飞行记录仪：mcp-gate（支持 1 秒体检本机 Cursor/Claude 配置 + 文件一键回滚）`
* **正文**：
  ```markdown
  最近高频用 Claude Code / Cursor 接各种 MCP Server，一直有个很纠结的痛点：
  - 要么每次工具调用都弹窗点确认，烦到崩溃；
  - 要么直接开全自动放行，但很担心 Prompt Injection、恶意/被投毒的 MCP 工具偷偷读 `.env` / `~/.ssh`，或者把项目代码改烂还不好回退。

  于是用 Rust + 内嵌 React 写了个 **8.2 MB 单文件开源工具 `mcp-gate`**（MIT 协议，全工作区 `#![forbid(unsafe_code)]`）：

  ### 几个我自己最满意的硬核细节
  1. **1 秒本机 MCP 配置安全体检（纯只读）**：运行 `mcp-gate scan`，自动扫描本机 Claude Desktop / Cursor / Claude Code / Windsurf 的 `mcp.json`，揪出明文硬编码的 API Key、未锁版本的 `npx -y` 供应链风险、挂载 `/` 或 `~` 的过宽文件权限，直接给 A–F 评分。
  2. **MCP 工具投毒 & Rug-Pull 防御**：首次见到工具对 `(name, description, inputSchema)` 做键序无关的 SHA-256 指纹锁定；后续如果上游悄悄篡改描述，或者藏了 `<IMPORTANT>` 注入指令、不可见零宽 Unicode/Bidi 字符，直接剥离不让 Agent 看到。
  3. **双向密钥脱敏 + 路径软链接防穿越**：正则 + 香农熵双层检测，出站防本地密钥传给远程 MCP，入站防 `.env`/数据库连接串进云端大模型上下文；路径规则会先做 `..` 消解与 `canonicalize()` 符号链接解析。
  4. **不污染 `.git` 的飞行记录仪 + 一键回滚**：SQLite WAL 记录全量脱敏轨迹与**每个工具估算 Token 消耗**（一眼找出吃光上下文的 MCP 工具）；写文件前保存内容寻址影子快照，内嵌 Web 控制台直接看红绿逐行 Diff，一键恢复原文件。
  5. **防本地 CSRF 与 DNS Rebinding**：内嵌审批面板仅监听 `127.0.0.1`，校验 `Host` + `Origin` + 启动随机生成的 256-bit Token，挂起审批时同时弹 macOS/Linux 系统原生桌面通知。

  ### 性能实测（Apple Silicon，10,000 次压测）
  - 策略评估 + 14 类密钥脱敏 + 投毒扫描全链路：**p50 10.7 µs / p99 13.7 µs**（约 9.1 万 ops/s）。

  ### 15 秒零配置试玩（不需要任何 API Key）
  仓库地址：https://github.com/0718lol/mcp-gate

  安装后跑一行 `mcp-gate demo`，内置了模拟恶意 Agent 攻防剧本，可以直接在浏览器里体验拦截、打码、工具剥离、实时审批和一键回滚。

  欢迎 V 友们拍砖、提 Issue 或 PR！
  ```

---

## 5. 两大中文流量放大器自荐投稿模板

### 5.1 阮一峰《科技爱好者周刊》自荐（提 Issue 到 `ruanyf/weekly`）
```markdown
1. 项目名称：mcp-gate
2. 项目地址：https://github.com/0718lol/mcp-gate
3. 项目简介：一个 8.2 MB 单文件 Rust 编写的 AI Agent / MCP 本地零信任防火墙、双向密钥脱敏代理与飞行记录仪。支持一行命令 `mcp-gate scan` 体检本机 Claude/Cursor 的 MCP 安全配置，防御 MCP 工具投毒（Rug-Pull）与 `.env` 密钥泄露，并在不污染 Git 历史的前提下支持 Agent 改错文件一键回滚。
4. 为什么推荐：MCP 生态爆发后，本地 Agent 工具调用的安全与可观测性是高频痛点。该项目零外部依赖、全工作区禁用 `unsafe`、热路径延迟 p99 仅 13.7 微秒，还内置 `mcp-gate demo` 无需 API Key 即可 15 秒上手体验。
```

### 5.2 HelloGitHub 自荐（提 Issue 到 `521xueweihan/HelloGitHub`）
```markdown
- 项目名称：mcp-gate
- 项目地址：https://github.com/0718lol/mcp-gate
- 项目语言：Rust / TypeScript
- 一句话介绍：面向 AI Agent 与 MCP Server 的单文件零信任防火墙、双向密钥脱敏与一键回滚飞行记录仪。
- 核心亮点：
  1. 支持 `mcp-gate scan` 一秒审计本机 Claude/Cursor/Windsurf 的 MCP 配置隐患（明文密钥、未锁版 `npx`、过宽目录权限）；
  2. 防御 MCP 工具投毒（Tool Poisoning / Rug-Pull / 不可见 Unicode 隐写）与路径穿越绕过；
  3. 内嵌 React 实时审批面板 + 红绿逐行 Diff 影子快照一键回滚，内置 `mcp-gate demo` 零配置体验。
```
