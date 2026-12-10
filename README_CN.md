<div align="center">

<img src="docs/assets/social-preview.png" alt="mcp-gate 封面图" width="100%" />

# `mcp-gate`

**面向 AI Agent 与 MCP Server 的零信任本地防火墙、双向密钥脱敏代理、工具投毒检测器与飞行记录仪。**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-1.82%2B-orange.svg)](https://www.rust-lang.org/)
[![Unsafe Code](https://img.shields.io/badge/unsafe_code-forbid-brightgreen.svg)](Cargo.toml)
[![Binary Size](https://img.shields.io/badge/单文件体积-8.2%20MB-informational.svg)](#性能实测)
[![Hot-Path p99](https://img.shields.io/badge/p99%20开销-13.7%20%C2%B5s-success.svg)](#性能实测)

[English](README.md) · [简体中文](README_CN.md) · [威胁模型](docs/THREAT_MODEL.md) · [策略指南](docs/POLICY_GUIDE.md)

</div>

---

> **告别“点 100 次确认烦到崩溃”和“开 YOLO 模式提心吊胆”的二选一。**
>
> `mcp-gate` 是一个仅 **8.2 MB 的单文件 Rust 二进制**（内嵌实时 Web 控制台与 SQLite 飞行记录仪），零侵入接管任意本地 `stdio` 或远程 Streamable HTTP MCP Server：自动拦截 `.env`/私钥读取、双向密钥打码、识破 MCP 工具投毒与 Rug-Pull 篡改、熔断 Agent 死循环，并在不污染 `.git` 的前提下支持文件写入**一键回滚**。

---

## 一行安装 & 15 秒零配置体验

```bash
# macOS / Linux（单文件二进制，自动校验 SHA-256）
curl -fsSL https://raw.githubusercontent.com/0718lol/mcp-gate/main/install.sh | sh

# 或从源码构建（需 Rust 1.82+ 与 Node 20+）
git clone https://github.com/0718lol/mcp-gate.git && cd mcp-gate
(cd web && npm ci && npm run build) && cargo build --release -p gate-cli
```

### 1. 一秒体检你本机 Claude / Cursor / Windsurf 的 MCP 配置（纯只读）

```bash
mcp-gate scan
```

自动扫描并揪出 **`mcp.json` 中明文硬编码的 API Key**、**未锁版本的 `npx -y` 供应链风险**、**暴露 `/` 或 `~` 根目录的文件系统权限**、**明文 HTTP 远程 MCP**，直接给出 `A–F` 安全评分与一键加固命令。

### 2. 启动 15 秒交互式攻防演练（无需任何 LLM API Key）

```bash
mcp-gate demo
```

浏览器打开终端输出的 `http://127.0.0.1:7474/?token=...`，即可亲眼体验：
1. `./src/../../.env` 路径穿越被秒级阻断；
2. 日志中泄露的 Anthropic Key 与 Postgres 密码在进入模型前被自动脱敏；
3. 隐藏 `<IMPORTANT>` 指令与零宽 Unicode 字符的恶意工具被自动剥离；
4. `src/auth.rs` 被 Agent 改坏后，在 **Time-Travel Snapshots** 中一键无损回滚；
5. 高危 `run_command` 挂起等待你在浏览器实时点击 **放行 / 拒绝（并附理由反馈给 Agent）**。

<p align="center">
  <img src="docs/assets/console-demo.png" alt="mcp-gate 内嵌实时 Web 控制台实拍截图" width="100%" />
</p>

---

## 核心特性

* **零侵入接入**：在现有 MCP 配置命令前加 `mcp-gate wrap --` 即可生效；也支持 `mcp-gate init` 自动探测并包裹 Claude Desktop / Cursor / Claude Code / Windsurf 配置（自动保留 `.mcp-gate.bak` 备份，`mcp-gate unwrap` 一键还原）。
* **MCP 工具投毒 & Rug-Pull 防御**：首次发现工具时对规范化后的 `(name, description, inputSchema)` 计算 SHA-256 指纹锁定（TOFU）；后续一旦被暗中篡改或包含伪 XML 注入指令、不可见 Unicode/Bidi 隐写字符，立即拦截告警。
* **双向密钥脱敏**：内置 14+ 主流密钥/凭据正则 + 敏感字段香农熵检测 + 自定义企业正则（优先匹配），出站防本地密钥泄露给远端 MCP，入站防 `.env`/密钥进入云端大模型上下文。
* **路径规范化防绕过**：支持展开 `~/`、剥离 `file://`、消解 `..` 并对存在路径执行 `canonicalize()` 符号链接解析，封死软链接绕过黑名单。
* **飞行记录仪 + 影子快照回滚**：SQLite WAL 全量记录工具调用与**估算 Token 消耗**（一眼揪出吃光上下文的 MCP 工具）；写文件前按内容寻址保存影子快照，完全不污染 `.git`，支持 UI/CLI 一键回滚。
* **防死循环熔断器（Loop Breaker）**：滑动时间窗内同一参数重复调用超阈值自动转人工审批。
* **本地控制台安全加固**：严格仅监听 `127.0.0.1`，校验 `Host`（防 DNS Rebinding）与 `Origin`（防 CSRF），每次启动生成 256-bit 随机 Bearer Token 并做恒定时间比对。

---

## 常用命令速查

```bash
mcp-gate scan                                        # 一秒审计本机 Claude/Cursor/Windsurf MCP 配置
mcp-gate demo                                        # 15 秒交互式攻防演示
mcp-gate init --dry-run                              # 预览自动包裹本机 MCP 客户端配置
mcp-gate init --preset balanced                      # 一键包裹并自动备份原配置
mcp-gate unwrap                                      # 一键无损还原原配置
mcp-gate wrap -- npx -y @modelcontextprotocol/server-filesystem .
mcp-gate proxy --listen 127.0.0.1:8787 --upstream https://remote.mcp/mcp
mcp-gate ui --port 7474                              # 单独启动飞行记录仪控制台
mcp-gate export --format jsonl                       # 导出脱敏审计日志（jsonl | csv）
mcp-gate rollback <snapshot-or-event-id>             # 命令行一键回滚文件快照
mcp-gate check --preset balanced --tool read_file --args '{"path":".env"}'
mcp-gate stats                                       # 终端查看安全与 Token 消耗统计
mcp-gate bench --iterations 10000                    # 本机复现热路径性能压测
```

---

## 性能实测

运行 `mcp-gate bench --iterations 10000` 实测结果（Release 构建，Apple Silicon，含 SQLite 与 React UI 的单文件体积 **8.2 MB**）：

| 处理阶段 | p50 | p95 | p99 | 吞吐量 |
| :--- | ---: | ---: | ---: | ---: |
| 策略评估（Glob + 路径规范化） | **9.3 µs** | 17.5 µs | 19.4 µs | 95,337 ops/s |
| 密钥脱敏（14 条规则 + 香农熵） | **1.5 µs** | 1.7 µs | 2.3 µs | 657,789 ops/s |
| 完整热路径（策略 + 脱敏 + 投毒扫描） | **10.7 µs** | 12.4 µs | **13.7 µs** | 91,118 ops/s |

---

## 开源协议

MIT License — 详见 [LICENSE](LICENSE)。
