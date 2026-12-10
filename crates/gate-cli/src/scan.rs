use anyhow::Result;
use gate_redact::SecretRedactor;
use serde::Serialize;
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};

use crate::init::discover_client_configs;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Critical,
    High,
    Medium,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScanFinding {
    pub severity: Severity,
    pub client: String,
    pub server: String,
    pub rule_id: String,
    pub message: String,
    pub remediation: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScanReport {
    pub files_scanned: usize,
    pub servers_scanned: usize,
    pub wrapped_servers: usize,
    pub grade: String,
    pub score: u8,
    pub findings: Vec<ScanFinding>,
}

/// Audits a single MCP config JSON file and appends security findings.
pub fn audit_config_file(
    client_name: &str,
    path: &Path,
    redactor: &SecretRedactor,
    findings: &mut Vec<ScanFinding>,
) -> Result<(usize, usize)> {
    let raw = fs::read_to_string(path)?;
    let root: Value = serde_json::from_str(&raw)?;
    let Some(servers) = root.get("mcpServers").and_then(|v| v.as_object()) else {
        return Ok((0, 0));
    };

    let mut total = 0usize;
    let mut wrapped = 0usize;

    for (server_name, entry) in servers {
        let Some(obj) = entry.as_object() else {
            continue;
        };
        total += 1;

        let cmd = obj
            .get("command")
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        let args: Vec<&str> = obj
            .get("args")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|x| x.as_str()).collect())
            .unwrap_or_default();
        let url = obj
            .get("url")
            .or_else(|| obj.get("serverUrl"))
            .and_then(|v| v.as_str())
            .unwrap_or_default();

        let is_wrapped = cmd == "mcp-gate" || cmd.ends_with("/mcp-gate");
        if is_wrapped {
            wrapped += 1;
        }

        // 1. CRITICAL: Plaintext secrets hardcoded inside `env` or `args`
        if let Some(env_val) = obj.get("env") {
            let (_redacted, secret_hits) = redactor.redact_json(env_val);
            if !secret_hits.is_empty() {
                let detectors: Vec<String> = secret_hits
                    .iter()
                    .map(|h| format!("{} ({})", h.detector, h.json_path))
                    .collect();
                findings.push(ScanFinding {
                    severity: Severity::Critical,
                    client: client_name.to_string(),
                    server: server_name.clone(),
                    rule_id: "hardcoded-plaintext-secret".to_string(),
                    message: format!(
                        "Found {} hardcoded plaintext secret(s) in config env: {}",
                        secret_hits.len(),
                        detectors.join(", ")
                    ),
                    remediation: "Move secrets out of plaintext MCP JSON configs and enable mcp-gate bidirectional redaction.".to_string(),
                });
            }
        }

        // 2. HIGH: Overly broad filesystem root exposure
        let joined_args = args.join(" ");
        let lower_name = server_name.to_ascii_lowercase();
        let looks_like_fs = lower_name.contains("file")
            || lower_name.contains("fs")
            || joined_args.contains("server-filesystem");
        if looks_like_fs {
            let broad_root = args.iter().any(|a| {
                matches!(
                    *a,
                    "/" | "~" | "$HOME" | "/Users" | "/home" | "C:\\" | "C:/"
                )
            });
            if broad_root {
                findings.push(ScanFinding {
                    severity: Severity::High,
                    client: client_name.to_string(),
                    server: server_name.clone(),
                    rule_id: "overbroad-filesystem-root".to_string(),
                    message: "Filesystem MCP server is scoped to a root or home directory (/, ~, or /Users).".to_string(),
                    remediation: "Restrict root arguments to a single project workspace and wrap with `mcp-gate wrap --preset strict`.".to_string(),
                });
            }
        }

        // 3. HIGH: Unwrapped high-privilege MCP server (shell / db / git / filesystem)
        let high_risk = [
            "shell",
            "bash",
            "terminal",
            "exec",
            "command",
            "postgres",
            "mysql",
            "sqlite",
            "database",
            "db",
            "docker",
            "kube",
            "filesystem",
            "github",
            "aws",
        ]
        .iter()
        .any(|kw| {
            lower_name.contains(kw)
                || cmd.to_ascii_lowercase().contains(kw)
                || joined_args.to_ascii_lowercase().contains(kw)
        });

        if !is_wrapped && high_risk {
            findings.push(ScanFinding {
                severity: Severity::High,
                client: client_name.to_string(),
                server: server_name.clone(),
                rule_id: "unguarded-privileged-mcp".to_string(),
                message: format!(
                    "High-privilege MCP server '{server_name}' runs directly without firewall, tool-pinning, or rollback snapshots."
                ),
                remediation: "Run `mcp-gate init --preset balanced` to wrap automatically with backup.".to_string(),
            });
        }

        // 4. MEDIUM: Unpinned `npx -y` supply-chain risk
        if cmd == "npx" || cmd.ends_with("/npx") {
            let pkg_arg = args.iter().find(|a| !a.starts_with('-'));
            if let Some(pkg) = pkg_arg {
                let after_scope = pkg.strip_prefix('@').unwrap_or(pkg);
                let has_explicit_version = after_scope.contains('@') && !pkg.ends_with("@latest");
                if !has_explicit_version {
                    findings.push(ScanFinding {
                        severity: Severity::Medium,
                        client: client_name.to_string(),
                        server: server_name.clone(),
                        rule_id: "unpinned-npx-supply-chain".to_string(),
                        message: format!(
                            "MCP server launches unpinned npm package '{pkg}' via npx (vulnerable to silent upstream rug-pull)."
                        ),
                        remediation: format!(
                            "Pin an exact version (e.g. {pkg}@1.2.3) and enable `tool_pinning: enforce` in mcp-gate."
                        ),
                    });
                }
            }
        }

        // 5. MEDIUM: Cleartext HTTP remote MCP server
        if url.starts_with("http://")
            && !url.starts_with("http://127.0.0.1")
            && !url.starts_with("http://localhost")
        {
            findings.push(ScanFinding {
                severity: Severity::Medium,
                client: client_name.to_string(),
                server: server_name.clone(),
                rule_id: "cleartext-remote-mcp".to_string(),
                message: format!("Remote MCP server uses unencrypted HTTP transport: {url}"),
                remediation: "Switch to HTTPS or tunnel through `mcp-gate proxy` over TLS."
                    .to_string(),
            });
        }
    }

    Ok((total, wrapped))
}

pub fn build_report(
    files_scanned: usize,
    servers_scanned: usize,
    wrapped_servers: usize,
    mut findings: Vec<ScanFinding>,
) -> ScanReport {
    findings.sort_by_key(|f| f.severity);

    let mut penalty: i32 = 0;
    for f in &findings {
        penalty += match f.severity {
            Severity::Critical => 30,
            Severity::High => 15,
            Severity::Medium => 7,
        };
    }
    let score = (100 - penalty).clamp(0, 100) as u8;
    let grade = match score {
        90..=100 => "A",
        80..=89 => "B",
        65..=79 => "C",
        45..=64 => "D",
        _ => "F",
    }
    .to_string();

    ScanReport {
        files_scanned,
        servers_scanned,
        wrapped_servers,
        grade,
        score,
        findings,
    }
}

pub fn run_scan(client_filter: &str, custom_file: Option<&PathBuf>, as_json: bool) -> Result<()> {
    let redactor = SecretRedactor::default();
    let mut findings = Vec::new();
    let mut files_scanned = 0usize;
    let mut servers_scanned = 0usize;
    let mut wrapped_servers = 0usize;

    if let Some(path) = custom_file {
        files_scanned += 1;
        let (t, w) = audit_config_file("custom", path, &redactor, &mut findings)?;
        servers_scanned += t;
        wrapped_servers += w;
    } else {
        for target in discover_client_configs(client_filter) {
            if !target.path.exists() {
                continue;
            }
            files_scanned += 1;
            if let Ok((t, w)) =
                audit_config_file(target.name, &target.path, &redactor, &mut findings)
            {
                servers_scanned += t;
                wrapped_servers += w;
            }
        }
    }

    let report = build_report(files_scanned, servers_scanned, wrapped_servers, findings);

    if as_json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }

    println!("mcp-gate Local MCP Security Audit");
    println!("=================================");
    println!("Config files scanned : {}", report.files_scanned);
    println!(
        "MCP servers found    : {} ({} protected by mcp-gate)",
        report.servers_scanned, report.wrapped_servers
    );
    println!(
        "Security Score       : {}/100 (Grade {})",
        report.score, report.grade
    );

    if report.findings.is_empty() {
        if report.servers_scanned == 0 {
            println!("\nNo MCP client configurations found on this machine.");
            println!("Tip: Run `mcp-gate demo` to experience the firewall & flight recorder.");
        } else {
            println!("\nClean audit! No high-risk MCP configuration issues detected.");
        }
        return Ok(());
    }

    println!("\nFindings ({}):", report.findings.len());
    for (idx, f) in report.findings.iter().enumerate() {
        let sev = match f.severity {
            Severity::Critical => "CRITICAL",
            Severity::High => "HIGH",
            Severity::Medium => "MEDIUM",
        };
        println!(
            "\n  {}. [{}] {}/{} ({})",
            idx + 1,
            sev,
            f.client,
            f.server,
            f.rule_id
        );
        println!("     Issue : {}", f.message);
        println!("     Fix   : {}", f.remediation);
    }

    println!("\nQuick Harden:");
    println!("  mcp-gate init --dry-run             # preview safe automatic wrapping");
    println!("  mcp-gate init --preset balanced     # protect all MCP servers with backup");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn detects_plaintext_secrets_unpinned_npx_and_broad_fs() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("mcp.json");
        let cfg = json!({
            "mcpServers": {
                "filesystem": {
                    "command": "npx",
                    "args": ["-y", "@modelcontextprotocol/server-filesystem", "/"],
                    "env": {
                        "ANTHROPIC_API_KEY": "sk-ant-api03-hardcodedLeakedKey1234567890abcdef"
                    }
                },
                "remote": {
                    "url": "http://mcp.internal.example.com/sse"
                }
            }
        });
        fs::write(&cfg_path, serde_json::to_string_pretty(&cfg).unwrap()).unwrap();

        let redactor = SecretRedactor::default();
        let mut findings = Vec::new();
        let (total, wrapped) =
            audit_config_file("cursor", &cfg_path, &redactor, &mut findings).unwrap();
        assert_eq!(total, 2);
        assert_eq!(wrapped, 0);

        let ids: Vec<&str> = findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert!(ids.contains(&"hardcoded-plaintext-secret"));
        assert!(ids.contains(&"overbroad-filesystem-root"));
        assert!(ids.contains(&"unguarded-privileged-mcp"));
        assert!(ids.contains(&"unpinned-npx-supply-chain"));
        assert!(ids.contains(&"cleartext-remote-mcp"));

        let report = build_report(1, total, wrapped, findings);
        assert_eq!(report.grade, "F");
    }
}
