<div align="center">

<img src="docs/assets/social-preview.png" alt="mcp-gate 封面图" width="100%" />

# `mcp-gate`

**面向 AI Agent 与 MCP Server 的零信任本地防火墙、双向密钥脱敏代理、工具投毒检测器与飞行记录仪。**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-1.82%2B-orange.svg)](https://www.rust-lang.org/)
[![Unsafe Code](https://img.shields.io/badge/unsafe_code-forbid-brightgreen.svg)](Cargo.toml)
[![Binary Size](https://img.shields.io/badge/单文件体积-8.5%20MB-informational.svg)](#性能实测)
[![Hot-Path p50](https://img.shields.io/badge/p50%20开销-35%20%C2%B5s-success.svg)](#性能实测)

[English](README.md) · [简体中文](README_CN.md) · [威胁模型](docs/THREAT_MODEL.md) · [策略指南](docs/POLICY_GUIDE.md)

</div>

---

> **告别“点 100 次确认烦到崩溃”和“开 YOLO 模式提心吊胆”的二选一。**
>
> `mcp-gate` 是一个仅 **8.5 MB 的单文件 Rust 二进制**（内嵌多进程共享 Web 控制台、零 Docker OS 级 `--sandbox` 沙箱与 SHA-256 防篡改 SQLite 飞行记录仪），零侵入接管任意本地 `stdio` 或远程 Streamable HTTP MCP Server：自动拦截 `.env`/私钥读取、云元数据 SSRF 与“致命三要素（Lethal Trifecta）”外泄、双向密钥打码、自动压缩超长输出省 Token、识破工具投毒与 Rug-Pull，并在不污染 `.git` 的前提下支持文件写入**一键回滚**。

---

## 一行安装 & 15 秒零配置体验

```bash
# Homebrew（macOS / Linux，支持 Intel 与 ARM64）
brew install 0718lol/tap/mcp-gate

# 或通用安装脚本（macOS / Linux，强制 fail-closed SHA-256 校验）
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

* **多进程共享本地控制面（Shared Control Plane）**：Claude Desktop / Cursor / Claude Code 同时启动 5 个或 10 个 `mcp-gate wrap` 实例时，自动通过 `0600` 权限的 `control-plane.json` 挂载到**同一个本地控制台**，所有实时事件和跨进程人工审批汇聚到一个标签页，告别端口碎片化。
* **零 Docker OS 级子进程沙箱（`--sandbox`）**：macOS 原生调用 `/usr/bin/sandbox-exec`（Seatbelt）、Linux 调用 `bwrap`（Bubblewrap），在内核层把上游 MCP 二进制的写权限死锁在 `--sandbox-allow-dir` 工作区，彻底屏蔽 `~/.ssh`、`~/.aws`、`~/.gnupg`、`~/.kube`、`~/.mcp-gate` 与 `.env*`，并支持 `--sandbox-no-network` 断网隔离。
* **会话污点追踪（Lethal Trifecta）+ URL SSRF 防火墙**：同一会话一旦同时接触“私密数据 + 不可信外部内容”，后续外连/Shell 调用自动升级为强制人工确认；递归解析 URL 参数拦截 AWS/GCP/阿里云元数据 (`169.254.169.254` / `100.100.100.200`)、私网 IP 及十进制/十六进制混淆 IP。
* **输出 Token 预算与智能压缩（`output_guard`）**：超长 MCP 工具输出自动保留头尾关键上下文进行 UTF-8 安全压缩，完整脱敏原文落盘归档至 `~/.mcp-gate/blobs/<sha>.txt`，并在 CLI `stats` 与 Web 控制台实时统计省下的 Token 数。
* **MCP 工具投毒 & Rug-Pull 防御**：首次发现工具时对规范化后的 `(name, description, inputSchema)` 计算 SHA-256 指纹锁定（TOFU）；后续一旦被暗中篡改或包含伪 XML 注入指令、不可见 Unicode/Bidi 隐写字符，既从 `tools/list` 剥离，又阻断直接 `tools/call`。
* **双向密钥脱敏**：内置 14+ 主流密钥/凭据正则 + 敏感字段香农熵检测 + 自定义企业正则（优先匹配），覆盖出站参数、入站结果以及 JSON-RPC 错误载荷。
* **防篡改 SHA-256 哈希链飞行记录仪 + 影子快照回滚**：SQLite WAL 全量事件首尾链接 SHA-256 哈希链（`mcp-gate verify-log` 一键验真）；写文件前保存内容寻址影子快照，完全不污染 `.git`，支持 UI/CLI 一键回滚。
* **本地控制台安全加固**：严格仅监听 `127.0.0.1`，校验 `Host`（防 DNS Rebinding）与 `Origin`（防 CSRF），附带 `X-Frame-Options: DENY` / `CSP` 与 256-bit 随机 Bearer Token 恒定时间认证。

---

## 常用命令速查

```bash
mcp-gate scan                                        # 一秒审计本机 Claude/Cursor/Windsurf MCP 配置
mcp-gate demo                                        # 15 秒 8 步交互式攻防演示（含 SSRF / 压缩 / 致命三要素）
mcp-gate init --dry-run                              # 预览自动包裹本机 MCP 客户端配置
mcp-gate init --preset balanced                      # 一键包裹并自动备份原配置
mcp-gate unwrap                                      # 一键无损还原原配置
mcp-gate wrap --sandbox --sandbox-no-network -- \
  npx -y @modelcontextprotocol/server-filesystem .   # 包裹并启用零 Docker OS 内核级沙箱
mcp-gate proxy --listen 127.0.0.1:8787 --upstream https://remote.mcp/mcp
mcp-gate ui --port 7474                              # 启动共享主控制台（后续 wrap 自动挂载）
mcp-gate verify-log                                  # 密码学校验 SQLite 审计日志 SHA-256 哈希链
mcp-gate export --format jsonl                       # 导出脱敏审计日志（jsonl | csv）
mcp-gate rollback <snapshot-or-event-id>             # 命令行一键回滚文件快照
mcp-gate check --preset balanced --tool read_file --args '{"path":".env"}'
mcp-gate stats                                       # 终端查看安全拦截、Token 消耗与省下的 Token
mcp-gate bench --iterations 10000                    # 本机复现热路径性能压测
```

---

## 性能实测

运行 `mcp-gate bench --iterations 10000` 实测结果（Release 构建，Apple Silicon，含 SQLite、OS 沙箱与 React UI 的单文件体积 **8.5 MB**）：

| 处理阶段 | p50 | p95 | p99 | 吞吐量 |
| :--- | ---: | ---: | ---: | ---: |
| 策略评估（Glob + 祖先软链解析 + SSRF + 污点追踪） | **32.4 µs** | 46.4 µs | 61.6 µs | 28,683 ops/s |
| 密钥脱敏（14 条规则 + 香农熵） | **1.5 µs** | 1.7 µs | 2.0 µs | 641,257 ops/s |
| 完整热路径（策略 + 脱敏 + 投毒扫描） | **35.2 µs** | 41.0 µs | **55.4 µs** | 27,452 ops/s |

---

## 开源协议

MIT License — 详见 [LICENSE](LICENSE)。
