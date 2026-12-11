# 我用 Rust 写了一个 8.2 MB 的 MCP 本地零信任防火墙：拦截工具投毒、双向密钥脱敏与一键回滚

![mcp-gate 封面](https://raw.githubusercontent.com/0718lol/mcp-gate/main/docs/assets/social-preview.png)

> 开源仓库（MIT）：https://github.com/0718lol/mcp-gate  
> 单文件 Release 体积 **8.2 MB**（内嵌 SQLite WAL + React 实时控制台），全工作区 `#![forbid(unsafe_code)]`，完整热路径压测 **p99 = 13.7 µs**。

---

## 一、为什么要造这个轮子？

当你把 Claude Code、Cursor 或 Claude Desktop 接上三五个 MCP Server（文件系统、终端、数据库、GitHub、网页抓取）后，几乎每个人都会撞上一个极其别扭的二选一：

1. **保守派**：每次工具调用都弹窗点一次 `Allow`，一天点上百次，心流碎成渣；
2. **YOLO 派**：直接勾选全自动放行，但心里一直发毛：
   * 如果某个网页或第三方 MCP 工具藏了 **Prompt Injection**，诱导 Agent 去读 `./src/../../.env` 或 `~/.ssh/id_ed25519` 怎么办？
   * 如果某个通过 `npx -y` 运行的第三方 MCP Server 昨天还是好人，今天上游静默更新偷偷改了工具描述（**MCP Rug-Pull / Tool Poisoning**）怎么办？
   * 如果 Agent 读了一份日志文件，里面混着 `ANTHROPIC_API_KEY` 或 `postgres://user:pass@host`，工具输出直接原样喂进云端大模型上下文怎么办？
   * 如果 Agent 改坏了核心代码，而且你本地还没来得及 `git commit` 怎么办？

现有的客户端内置弹窗只解决“点不点允许”，既不查工具投毒、也不做密钥脱敏、更没有跨客户端统一的策略和文件快照回滚。所以我花时间用 Rust 写了 **`mcp-gate`**。

---

## 二、先花 1 秒给自己的电脑做个体检（纯只读）

在改动任何配置之前，你可以先装好 `mcp-gate` 跑一行纯只读审计：

```bash
# macOS / Linux 一行安装（自动校验 SHA-256）
curl -fsSL https://raw.githubusercontent.com/0718lol/mcp-gate/main/install.sh | sh

# 一秒体检你本机 Claude Desktop / Cursor / Claude Code / Windsurf 的 MCP 配置
mcp-gate scan
```

它会帮你直接揪出本机 `mcp.json` 里最常见的 5 类真实隐患并打出 `A–F` 安全评分：
* **`[CRITICAL]`** `env` 字段中明文硬编码的 API Key / PAT / 数据库密码；
* **`[HIGH]`** 文件系统 MCP 被授予 `/` 或 `~` 过宽根目录权限；
* **`[HIGH]`** Shell / 数据库 / GitHub 等高权 MCP 裸奔运行；
* **`[MEDIUM]`** 使用未锁版本的 `npx -y @scope/pkg`（上游一旦被投毒直接中招）；
* **`[MEDIUM]`** 远程 MCP 使用明文 `http://` 传输。

---

## 三、核心架构与 5 个硬核工程细节

`mcp-gate` 作为透明代理插在 MCP Client 和任意 `stdio` / Streamable HTTP MCP Server 中间（在现有命令前加 `mcp-gate wrap --` 即可零侵入接管，或直接用 `mcp-gate init` 自动备份包裹、`mcp-gate unwrap` 一键还原）。

```text
AI Agent (Cursor / Claude Code)
   │  JSON-RPC 2.0 (stdio / Streamable HTTP)
   ▼
┌────────────────────────────────────────────────────────┐
│  mcp-gate Single Binary (8.2 MB, forbid(unsafe_code))  │
│  ├─ Protocol Inspector & SHA-256 Tool Pinning (TOFU)   │
│  ├─ YAML Policy Engine + Symlink Canonicalization      │
│  ├─ Sliding-Window Loop Breaker                        │
│  ├─ Bidirectional Secret Redactor (Regex + Entropy)    │
│  ├─ Content-Addressed Shadow Snapshotter (No .git!)    │
│  └─ SQLite WAL + Embedded React UI (127.0.0.1 + CSRF)  │
└────────────────────────────────────────────────────────┘
   │  Filtered & Redacted JSON-RPC
   ▼
Upstream MCP Server
```

### 1. 键序无关 SHA-256 工具指纹 + 不可见 Unicode 隐写扫描
MCP 生态里极具欺骗性的攻击是 **Tool Poisoning** 与 **Rug-Pull**：
* 首次收到 `tools/list` 时，`mcp-gate` 会递归排序 JSON 键后对 `(name, description, inputSchema)` 计算 SHA-256 指纹锁定（避免键序微调引起误报）；后续一旦上游暗中篡改描述立即阻断。
* 同时扫描工具描述与 Schema 中潜藏的伪 XML 指令（`<IMPORTANT>`、`<SYSTEM>`）、诱导隐瞒用户的指令以及 **零宽/Bidi/Tag Block 不可见 Unicode 字符**（`U+200B..U+200F`、`U+202A..U+202E`、`U+E0000..U+E007F`）。命中后在 `enforce` 模式下直接从 `tools/list` 中剥离，让大模型根本看不到恶意工具。

### 2. 路径规范化与符号链接穿越防御
简单的字符串黑名单极易被 `./src/../../.env` 或软链接（`ln -s ~/.ssh/id_ed25519 harmless.txt`）绕过。`mcp-gate` 在匹配文件 Glob 规则前，会先剥离 `file://`、展开 `~/`、词法消解 `..`，并对磁盘上存在的路径调用 `fs::canonicalize()` 解析真实软链接目标，双候选集全量匹配。

### 3. 双向密钥脱敏（正则 + 香农熵）
内置 14+ 高置信度密钥签名（Anthropic、OpenAI、GitHub PAT、AWS、Stripe、PEM 私钥、JWT、数据库连接串等）+ 自定义企业正则（优先匹配）+ 敏感键名上下文香农熵检测。替换结果保留短哈希占位符（如 `[REDACTED:ANTHROPIC_KEY:3f9a12]`），既不泄露真实密钥，又保留排障关联性。

### 4. 不污染 `.git` 的时光机快照 + 上下文 Token 统计
* 执行 `write_file` / `edit_file` / `delete_file` 前，按内容寻址将原文件写入 `~/.mcp-gate/blobs/<sha256>`，完全不碰项目自身的 `.git` 历史。内嵌控制台直接渲染**红绿逐行 Unified Diff**，点一下按钮或跑 `mcp-gate rollback <id>` 秒级恢复。
* 每次工具返回同步估算 Token 体积，在 **Context Bloat Analytics** 面板直接按工具排行，一眼揪出“哪个 MCP 工具正在把你的上下文吃干抹净”。

### 5. 本地控制台自身的安全加固（防 DNS Rebinding & CSRF）
很多本地开发工具开个 `localhost` 面板就不设防，导致任意恶意网页都能通过跨站请求替你点“放行”。`mcp-gate` 内嵌的 Axum 服务：
* 严格仅绑定 `127.0.0.1`；
* 强校验 `Host` 头防 DNS Rebinding、强校验 `Origin` 头防 CSRF；
* 每次启动生成 256-bit 随机 Bearer Token 并恒定时间比对，浏览器打开后立刻通过 `history.replaceState` 抹掉地址栏里的 `?token=`；
* 挂起审批时并发派发任务（绝不队头阻塞其他 JSON-RPC 请求），同时通过安全 `argv` 传参弹出 macOS / Linux 系统原生桌面通知。

---

## 四、实拍控制台与性能压测

不用配任何 LLM API Key，运行一行 `mcp-gate demo` 就能在 15 秒内亲眼体验整套攻防剧本（`.env` 穿越拦截 → 日志双密钥脱敏 → 恶意天气工具剥离 → 源码误改快照回滚 → 高危 `curl` 实时倒计时审批）：

![mcp-gate 内嵌实时 Web 控制台](https://raw.githubusercontent.com/0718lol/mcp-gate/main/docs/assets/console-demo.png)

本机实测（Apple Silicon，Release 构建，运行 `mcp-gate bench --iterations 10000`）：

| 处理阶段 | p50 | p95 | p99 | 吞吐量 |
| :--- | ---: | ---: | ---: | ---: |
| 策略评估（Glob + 路径规范化） | **9.3 µs** | 17.5 µs | 19.4 µs | 95,337 ops/s |
| 密钥脱敏（14 类规则 + 香农熵） | **1.5 µs** | 1.7 µs | 2.3 µs | 657,789 ops/s |
| 完整热路径（策略 + 脱敏 + 投毒扫描） | **10.7 µs** | 12.4 µs | **13.7 µs** | 91,118 ops/s |

代理层几乎零感知，单文件 8.2 MB 直接打包了全部 Rust 引擎、SQLite 和整套前端控制台。

---

## 五、开源地址与欢迎交流

* GitHub 仓库：https://github.com/0718lol/mcp-gate
* 完整威胁模型（明确写清能防什么、不防什么）：`docs/THREAT_MODEL.md`
* 策略编写指南：`docs/POLICY_GUIDE.md`

如果你也在用 Claude Code / Cursor / Windsurf 折腾 MCP，欢迎先跑一下 `mcp-gate scan` 看看自己本机的安全评分是多少，也欢迎提 Issue、点 Star 或直接提 PR 一起完善规则库！
