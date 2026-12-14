use std::process::{Command, Stdio};

/// Sends a best-effort, non-blocking native OS desktop notification when an Agent
/// triggers an interactive `ask` approval. Uses safe argument passing (zero shell/script injection).
pub fn send_approval_notification(
    server_name: &str,
    tool_name: &str,
    loop_breaker: bool,
    taint_escalated: bool,
) {
    if std::env::var("MCP_GATE_NO_NOTIFY")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false)
    {
        return;
    }

    let title = if taint_escalated {
        "mcp-gate · Lethal Trifecta Alert"
    } else if loop_breaker {
        "mcp-gate · Loop Breaker Tripped"
    } else {
        "mcp-gate · Approval Required"
    };
    let body =
        format!("Tool '{tool_name}' on server '{server_name}' is waiting for your decision.");

    tokio::task::spawn_blocking(move || {
        #[cfg(target_os = "macos")]
        {
            let _ = Command::new("osascript")
                .args([
                    "-e",
                    "on run argv",
                    "-e",
                    "display notification (item 1 of argv) with title (item 2 of argv)",
                    "-e",
                    "end run",
                    "--",
                    &body,
                    title,
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }

        #[cfg(target_os = "linux")]
        {
            let _ = Command::new("notify-send")
                .args([title, &body])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }

        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            let _ = (title, body);
        }
    });
}
