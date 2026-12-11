mod bench;
mod demo;
mod http_proxy;
mod init;
mod notify;
mod pipeline;
mod scan;
mod wrap;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use gate_policy::{PolicyConfig, PolicyEngine};
use gate_recorder::Recorder;
use gate_redact::SecretRedactor;
use gate_server::{spawn_ui_server, GateHub};
use std::path::PathBuf;
use std::sync::Arc;

use crate::pipeline::GatePipeline;

#[derive(Parser)]
#[command(
    name = "mcp-gate",
    version,
    about = "Zero-trust local firewall, bidirectional secret redactor, and flight recorder for AI Agents and MCP servers"
)]
struct Cli {
    /// Custom data directory for SQLite traces and shadow snapshots (default: ~/.mcp-gate)
    #[arg(long, global = true, env = "MCP_GATE_HOME")]
    data_dir: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Wrap any stdio MCP server transparently with firewall, redaction, and flight recording
    Wrap {
        /// Path to mcp-gate.yaml policy file
        #[arg(short, long)]
        config: Option<PathBuf>,

        /// Built-in preset if no --config is provided (balanced | strict | audit-only)
        #[arg(long, default_value = "balanced")]
        preset: String,

        /// Friendly name for the upstream MCP server in logs and UI
        #[arg(long)]
        server_name: Option<String>,

        /// Local UI port (0 = ephemeral free port, default: 7474 with automatic fallback)
        #[arg(long, default_value_t = 7474)]
        ui_port: u16,

        /// Disable embedded Web UI server (headless/CI mode)
        #[arg(long)]
        no_ui: bool,

        /// Upstream MCP server command and arguments (after `--`)
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },

    /// Run a Streamable HTTP / JSON-RPC reverse proxy for remote MCP servers
    Proxy {
        /// Local address to bind (default: 127.0.0.1:8787)
        #[arg(long, default_value = "127.0.0.1:8787")]
        listen: String,

        /// Upstream remote MCP HTTP endpoint URL
        #[arg(long)]
        upstream: String,

        /// Path to mcp-gate.yaml policy file
        #[arg(short, long)]
        config: Option<PathBuf>,

        /// Built-in preset if no --config is provided
        #[arg(long, default_value = "balanced")]
        preset: String,

        /// Friendly name for the upstream MCP server
        #[arg(long, default_value = "remote-mcp")]
        server_name: String,

        /// Local UI port
        #[arg(long, default_value_t = 7474)]
        ui_port: u16,
    },

    /// Launch the interactive 15-second security demo (no API keys required)
    Demo {
        /// Local UI port
        #[arg(long, default_value_t = 7474)]
        port: u16,
    },

    /// Open the standalone Flight Recorder & Rollback Web Console
    Ui {
        /// Local UI port
        #[arg(long, default_value_t = 7474)]
        port: u16,
    },

    /// Auto-detect and wrap MCP configs for Claude Desktop, Cursor, Claude Code, and Windsurf
    Init {
        /// Target client: all | claude-desktop | cursor | claude-code | windsurf
        #[arg(long, default_value = "all")]
        client: String,

        /// Policy preset to apply: balanced | strict | audit-only
        #[arg(long, default_value = "balanced")]
        preset: String,

        /// Preview changes without writing files
        #[arg(long)]
        dry_run: bool,
    },

    /// Restore wrapped MCP client configurations back to their original commands
    Unwrap {
        /// Target client: all | claude-desktop | cursor | claude-code | windsurf
        #[arg(long, default_value = "all")]
        client: String,

        /// Preview changes without writing files
        #[arg(long)]
        dry_run: bool,
    },

    /// Roll back a workspace file using a captured snapshot ID or event ID
    Rollback {
        /// Snapshot ID or Event ID
        id: String,
    },

    /// Validate a policy file and optionally simulate a tool call decision
    Check {
        /// Path to mcp-gate.yaml policy file
        #[arg(short, long)]
        config: Option<PathBuf>,

        /// Built-in preset if --config is omitted
        #[arg(long, default_value = "balanced")]
        preset: String,

        /// Tool name to simulate (e.g. read_file)
        #[arg(long)]
        tool: Option<String>,

        /// JSON arguments string to simulate (e.g. '{"path":".env"}')
        #[arg(long, default_value = "{}")]
        args: String,
    },

    /// Print a concise terminal summary of security events and context-bloat stats
    Stats,

    /// Audit local MCP client configs for plaintext secrets, unpinned npx packages, and broad access
    Scan {
        /// Target client: all | claude-desktop | cursor | claude-code | windsurf
        #[arg(long, default_value = "all")]
        client: String,

        /// Audit a specific MCP JSON config file instead of auto-discovering
        #[arg(short, long)]
        file: Option<PathBuf>,

        /// Output machine-readable JSON report (great for CI)
        #[arg(long)]
        json: bool,
    },

    /// Export Flight Recorder audit events to JSONL or CSV
    Export {
        /// Output format: jsonl | csv
        #[arg(long, default_value = "jsonl")]
        format: String,

        /// Maximum number of events to export
        #[arg(long, default_value_t = 500)]
        limit: usize,

        /// Optional file path (defaults to stdout)
        #[arg(short, long)]
        output: Option<PathBuf>,
    },

    /// Run a local hot-path latency benchmark (policy + redaction + poisoning scan)
    Bench {
        /// Number of benchmark iterations
        #[arg(long, default_value_t = 5000)]
        iterations: usize,
    },
}

fn load_policy(config: Option<&PathBuf>, preset: &str) -> Result<PolicyConfig> {
    if let Some(path) = config {
        Ok(PolicyConfig::from_file(path)?)
    } else {
        Ok(PolicyConfig::from_preset(preset)?)
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    // CRITICAL: Always route tracing logs to stderr so stdio JSON-RPC stdout is NEVER corrupted!
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .init();

    let cli = Cli::parse();
    let data_dir = cli.data_dir.unwrap_or_else(Recorder::default_data_dir);

    match cli.command {
        Commands::Wrap {
            config,
            preset,
            server_name,
            ui_port,
            no_ui,
            command,
        } => {
            let policy_cfg = load_policy(config.as_ref(), &preset)?;
            let redactor = Arc::new(SecretRedactor::new(
                &policy_cfg.security.redact_secrets.custom_patterns,
            )?);
            let policy = Arc::new(PolicyEngine::new(policy_cfg)?);
            let recorder = Recorder::open(&data_dir)?;
            let hub = GateHub::new();

            if !no_ui {
                let ui = spawn_ui_server(ui_port, recorder.clone(), hub.clone()).await?;
                eprintln!("[mcp-gate] Console: {}", ui.dashboard_url);
            }

            let cmd = command[0].clone();
            let args = command[1..].to_vec();
            let derived_name = server_name.unwrap_or_else(|| {
                std::path::Path::new(&cmd)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("mcp-server")
                    .to_string()
            });

            let session_id = recorder.start_session("mcp-client", &derived_name, "stdio")?;
            let pipeline =
                GatePipeline::new(derived_name, session_id, policy, redactor, recorder, hub);
            wrap::run_stdio_wrap(pipeline, cmd, args).await?;
        }

        Commands::Proxy {
            listen,
            upstream,
            config,
            preset,
            server_name,
            ui_port,
        } => {
            let policy_cfg = load_policy(config.as_ref(), &preset)?;
            let redactor = Arc::new(SecretRedactor::new(
                &policy_cfg.security.redact_secrets.custom_patterns,
            )?);
            let policy = Arc::new(PolicyEngine::new(policy_cfg)?);
            let recorder = Recorder::open(&data_dir)?;
            let hub = GateHub::new();

            let ui = spawn_ui_server(ui_port, recorder.clone(), hub.clone()).await?;
            eprintln!("[mcp-gate] Console: {}", ui.dashboard_url);

            let session_id = recorder.start_session("http-client", &server_name, "http")?;
            let pipeline =
                GatePipeline::new(server_name, session_id, policy, redactor, recorder, hub);
            http_proxy::run_http_proxy(pipeline, listen, upstream).await?;
        }

        Commands::Demo { port } => {
            let recorder = Recorder::open(&data_dir)?;
            demo::run_demo(port, recorder).await?;
        }

        Commands::Ui { port } => {
            let recorder = Recorder::open(&data_dir)?;
            let hub = GateHub::new();
            let ui = spawn_ui_server(port, recorder, hub).await?;
            eprintln!("[mcp-gate] Flight Recorder Console: {}", ui.dashboard_url);
            eprintln!("[mcp-gate] Data directory: {}", data_dir.display());
            eprintln!("[mcp-gate] Press Ctrl+C to stop.");
            tokio::signal::ctrl_c().await?;
        }

        Commands::Init {
            client,
            preset,
            dry_run,
        } => {
            init::run_init(&client, &preset, dry_run)?;
        }

        Commands::Unwrap { client, dry_run } => {
            init::run_unwrap(&client, dry_run)?;
        }

        Commands::Rollback { id } => {
            let recorder = Recorder::open(&data_dir)?;
            let restored = recorder.rollback(&id)?;
            println!(
                "Rolled back {} (snapshot {}) successfully.",
                restored.file_path, restored.id
            );
        }

        Commands::Check {
            config,
            preset,
            tool,
            args,
        } => {
            let policy_cfg = load_policy(config.as_ref(), &preset)?;
            let _ = SecretRedactor::new(&policy_cfg.security.redact_secrets.custom_patterns)?;
            let engine = PolicyEngine::new(policy_cfg)?;
            println!("Policy configuration is valid.");

            if let Some(tool_name) = tool {
                let parsed_args: serde_json::Value =
                    serde_json::from_str(&args).context("--args must be valid JSON")?;
                let decision = engine.evaluate_rules_only(&tool_name, &parsed_args);
                println!("{}", serde_json::to_string_pretty(&decision)?);
            }
        }

        Commands::Stats => {
            let recorder = Recorder::open(&data_dir)?;
            let stats = recorder.overview_stats()?;
            println!("mcp-gate Security & Telemetry Summary");
            println!("-------------------------------------");
            println!("Total intercepted calls : {}", stats.total_events);
            println!("Allowed                 : {}", stats.allowed_count);
            println!("Operator approved       : {}", stats.approved_count);
            println!("Blocked / Denied        : {}", stats.denied_count);
            println!("Secrets redacted        : {}", stats.secrets_redacted);
            println!(
                "Pinned tools (flagged)  : {} ({})",
                stats.pinned_tools, stats.flagged_tools
            );
            println!("Snapshots captured      : {}", stats.snapshots_count);
            println!("Estimated tool tokens   : {}", stats.total_est_tokens);
            if !stats.top_token_tools.is_empty() {
                println!("\nTop Context-Bloat Tools:");
                for t in stats.top_token_tools {
                    println!(
                        "  - {:<24} {:>8} tokens ({} calls, {:.1} ms avg)",
                        t.tool_name, t.total_tokens, t.call_count, t.avg_latency_ms
                    );
                }
            }
        }

        Commands::Scan { client, file, json } => {
            scan::run_scan(&client, file.as_ref(), json)?;
        }

        Commands::Export {
            format,
            limit,
            output,
        } => {
            let recorder = Recorder::open(&data_dir)?;
            let events = recorder.list_events(limit, None, None)?;
            let mut rendered = String::new();
            if format.eq_ignore_ascii_case("csv") {
                rendered.push_str("id,created_at,server_name,rpc_method,tool_name,decision,matched_rule,secrets_redacted,est_tokens,latency_ms\n");
                for ev in &events {
                    let tool = ev.tool_name.as_deref().unwrap_or("");
                    rendered.push_str(&format!(
                        "{},{},{},{},{},{},{},{},{},{}\n",
                        csv_escape(&ev.id),
                        ev.created_at,
                        csv_escape(&ev.server_name),
                        csv_escape(&ev.rpc_method),
                        csv_escape(tool),
                        csv_escape(&ev.decision),
                        csv_escape(&ev.matched_rule),
                        ev.secrets_redacted_count,
                        ev.est_tokens,
                        ev.latency_ms
                    ));
                }
            } else {
                for ev in &events {
                    rendered.push_str(&serde_json::to_string(ev)?);
                    rendered.push('\n');
                }
            }
            if let Some(path) = output {
                std::fs::write(&path, rendered)?;
                eprintln!("Exported {} event(s) to {}", events.len(), path.display());
            } else {
                print!("{rendered}");
            }
        }

        Commands::Bench { iterations } => {
            bench::run_bench(iterations)?;
        }
    }

    Ok(())
}

/// RFC 4180 CSV field escaper with spreadsheet formula-injection neutralization.
fn csv_escape(field: &str) -> String {
    let safe = if field.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        format!("'{field}")
    } else {
        field.to_string()
    };
    if safe.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", safe.replace('"', "\"\""))
    } else {
        safe
    }
}
