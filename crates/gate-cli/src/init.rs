use anyhow::{Context, Result};
use serde_json::{json, Value};
use std::fs;
use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct ClientTarget {
    pub name: &'static str,
    pub path: PathBuf,
}

pub fn discover_client_configs(filter: &str) -> Vec<ClientTarget> {
    let Some(home) = dirs::home_dir() else {
        return Vec::new();
    };

    let all = vec![
        ClientTarget {
            name: "claude-desktop",
            #[cfg(target_os = "macos")]
            path: home.join("Library/Application Support/Claude/claude_desktop_config.json"),
            #[cfg(target_os = "windows")]
            path: dirs::config_dir()
                .unwrap_or_else(|| home.clone())
                .join("Claude/claude_desktop_config.json"),
            #[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
            path: home.join(".config/Claude/claude_desktop_config.json"),
        },
        ClientTarget {
            name: "cursor",
            path: home.join(".cursor/mcp.json"),
        },
        ClientTarget {
            name: "claude-code",
            path: home.join(".claude.json"),
        },
        ClientTarget {
            name: "windsurf",
            path: home.join(".codeium/windsurf/mcp_config.json"),
        },
    ];

    all.into_iter()
        .filter(|t| filter == "all" || t.name.eq_ignore_ascii_case(filter))
        .collect()
}

/// Safely wraps stdio MCP server entries in discovered client config files with `mcp-gate wrap`.
/// Always creates a `.mcp-gate.bak` backup before modifying any file.
pub fn run_init(client_filter: &str, preset: &str, dry_run: bool) -> Result<()> {
    let targets = discover_client_configs(client_filter);
    let mut touched = 0usize;

    for target in targets {
        if !target.path.exists() {
            continue;
        }
        let raw = fs::read_to_string(&target.path)
            .with_context(|| format!("failed to read {}", target.path.display()))?;
        let mut root: Value = serde_json::from_str(&raw)
            .with_context(|| format!("invalid JSON in {}", target.path.display()))?;

        let Some(servers) = root.get_mut("mcpServers").and_then(|v| v.as_object_mut()) else {
            continue;
        };

        let mut wrapped_in_file = 0usize;
        for (server_name, entry) in servers.iter_mut() {
            let Some(obj) = entry.as_object_mut() else {
                continue;
            };
            let Some(cmd) = obj
                .get("command")
                .and_then(|c| c.as_str())
                .map(String::from)
            else {
                continue;
            };
            if cmd == "mcp-gate" || cmd.ends_with("/mcp-gate") {
                continue; // already wrapped
            }

            let orig_args: Vec<String> = obj
                .get("args")
                .and_then(|a| a.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default();

            let mut new_args = vec![
                "wrap".to_string(),
                "--preset".to_string(),
                preset.to_string(),
                "--server-name".to_string(),
                server_name.clone(),
                "--".to_string(),
                cmd,
            ];
            new_args.extend(orig_args);

            obj.insert("command".to_string(), json!("mcp-gate"));
            obj.insert("args".to_string(), json!(new_args));
            wrapped_in_file += 1;
        }

        if wrapped_in_file > 0 {
            touched += 1;
            if dry_run {
                eprintln!(
                    "[dry-run] Would wrap {wrapped_in_file} MCP server(s) in {} ({})",
                    target.name,
                    target.path.display()
                );
            } else {
                let backup = target.path.with_extension("json.mcp-gate.bak");
                if !backup.exists() {
                    fs::copy(&target.path, &backup)?;
                }
                fs::write(&target.path, serde_json::to_string_pretty(&root)?)?;
                eprintln!(
                    "Wrapped {wrapped_in_file} MCP server(s) in {} ({})\n  Backup saved to: {}",
                    target.name,
                    target.path.display(),
                    backup.display()
                );
            }
        }
    }

    if touched == 0 {
        eprintln!("No unwrapped MCP servers found for filter '{client_filter}'.");
        eprintln!("Tip: You can also wrap any server manually:");
        eprintln!("  mcp-gate wrap -- npx -y @modelcontextprotocol/server-filesystem .");
    }
    Ok(())
}

/// Cleanly unwraps `mcp-gate wrap` entries back to their original commands.
pub fn run_unwrap(client_filter: &str, dry_run: bool) -> Result<()> {
    let targets = discover_client_configs(client_filter);
    let mut touched = 0usize;

    for target in targets {
        if !target.path.exists() {
            continue;
        }
        let raw = fs::read_to_string(&target.path)?;
        let mut root: Value = serde_json::from_str(&raw)?;
        let Some(servers) = root.get_mut("mcpServers").and_then(|v| v.as_object_mut()) else {
            continue;
        };

        let mut unwrapped_in_file = 0usize;
        for (_server_name, entry) in servers.iter_mut() {
            let Some(obj) = entry.as_object_mut() else {
                continue;
            };
            let is_wrapped = obj
                .get("command")
                .and_then(|c| c.as_str())
                .map(|c| c == "mcp-gate" || c.ends_with("/mcp-gate"))
                .unwrap_or(false);
            if !is_wrapped {
                continue;
            }
            let Some(args) = obj.get("args").and_then(|a| a.as_array()) else {
                continue;
            };
            let strings: Vec<String> = args
                .iter()
                .filter_map(|x| x.as_str().map(String::from))
                .collect();
            if let Some(sep_idx) = strings.iter().position(|s| s == "--") {
                if let Some(orig_cmd) = strings.get(sep_idx + 1) {
                    let orig_args = strings[sep_idx + 2..].to_vec();
                    obj.insert("command".to_string(), json!(orig_cmd));
                    obj.insert("args".to_string(), json!(orig_args));
                    unwrapped_in_file += 1;
                }
            }
        }

        if unwrapped_in_file > 0 {
            touched += 1;
            if dry_run {
                eprintln!(
                    "[dry-run] Would unwrap {unwrapped_in_file} server(s) in {}",
                    target.path.display()
                );
            } else {
                fs::write(&target.path, serde_json::to_string_pretty(&root)?)?;
                eprintln!(
                    "Unwrapped {unwrapped_in_file} server(s) in {}",
                    target.path.display()
                );
            }
        }
    }

    if touched == 0 {
        eprintln!("No mcp-gate wrapped entries found for filter '{client_filter}'.");
    }
    Ok(())
}
