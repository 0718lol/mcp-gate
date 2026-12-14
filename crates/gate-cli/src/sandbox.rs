use anyhow::{bail, Context, Result};
#[cfg(any(target_os = "macos", test))]
use std::path::Path;
use std::path::PathBuf;
use tokio::process::Command;

#[derive(Debug, Clone, Default)]
pub struct SandboxConfig {
    pub enabled: bool,
    pub allow_dirs: Vec<PathBuf>,
    pub no_network: bool,
}

/// A prepared upstream child `Command` plus an optional guard keeping any temporary
/// OS sandbox profile file alive for the lifetime of the child process.
pub struct SandboxedCommand {
    pub command: Command,
    _profile_guard: Option<tempfile::NamedTempFile>,
}

/// Builds either a plain upstream child `Command` or an OS-sandboxed child `Command`:
/// - macOS: native `/usr/bin/sandbox-exec` (Seatbelt)
/// - Linux: `bwrap` (Bubblewrap mount/network namespaces)
///
/// The OS sandbox restricts writes to `allow_dirs` (defaulting to current working directory),
/// blocks access to high-value host credential directories (`~/.ssh`, `~/.aws`, `~/.gnupg`,
/// `~/.kube`, `~/.mcp-gate`, `.env*`, etc.), and optionally isolates outbound networking.
pub fn prepare_sandboxed_command(
    cmd: &str,
    args: &[String],
    cfg: &SandboxConfig,
) -> Result<SandboxedCommand> {
    if !cfg.enabled {
        let mut command = Command::new(cmd);
        command.args(args);
        return Ok(SandboxedCommand {
            command,
            _profile_guard: None,
        });
    }

    let allow_dirs = resolve_allow_dirs(&cfg.allow_dirs)?;

    #[cfg(target_os = "macos")]
    {
        build_macos_seatbelt_command(cmd, args, &allow_dirs, cfg.no_network)
    }

    #[cfg(target_os = "linux")]
    {
        build_linux_bwrap_command(cmd, args, &allow_dirs, cfg.no_network)
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (cmd, args, allow_dirs);
        bail!(
            "--sandbox OS process isolation currently supports macOS (Seatbelt) and Linux (Bubblewrap / bwrap)."
        );
    }
}

fn resolve_allow_dirs(configured: &[PathBuf]) -> Result<Vec<PathBuf>> {
    let raw = if configured.is_empty() {
        vec![std::env::current_dir().context("failed to determine current working directory")?]
    } else {
        configured.to_vec()
    };

    let mut resolved = Vec::new();
    for dir in raw {
        if let Ok(canon) = std::fs::canonicalize(&dir) {
            if !resolved.contains(&canon) {
                resolved.push(canon);
            }
        }
        if !resolved.contains(&dir) {
            resolved.push(dir);
        }
    }
    Ok(resolved)
}

#[cfg(any(target_os = "macos", test))]
fn escape_seatbelt_str(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

#[cfg(any(target_os = "macos", test))]
pub(crate) fn render_macos_seatbelt_profile(
    allow_dirs: &[PathBuf],
    home_dir: Option<&Path>,
    no_network: bool,
) -> String {
    let mut sb = String::new();
    sb.push_str("(version 1)\n");
    sb.push_str("(allow default)\n");
    sb.push_str("\n;; 1. Deny all filesystem writes by default\n");
    sb.push_str("(deny file-write* (subpath \"/\"))\n");
    sb.push_str("\n;; 2. Allow essential runtime devices & /tmp\n");
    sb.push_str("(allow file-write*\n");
    sb.push_str("  (literal \"/dev/null\")\n");
    sb.push_str("  (literal \"/dev/zero\")\n");
    sb.push_str("  (literal \"/dev/tty\")\n");
    sb.push_str("  (literal \"/dev/dtracehelper\")\n");
    sb.push_str("  (subpath \"/tmp\")\n");
    sb.push_str("  (subpath \"/private/tmp\")\n");
    sb.push_str(")\n");

    if !allow_dirs.is_empty() {
        sb.push_str("\n;; 3. Allow writes strictly within configured workspace directories\n");
        sb.push_str("(allow file-write*\n");
        for dir in allow_dirs {
            let escaped = escape_seatbelt_str(&dir.to_string_lossy());
            sb.push_str(&format!("  (subpath \"{escaped}\")\n"));
        }
        sb.push_str(")\n");
    }

    if no_network {
        sb.push_str("\n;; 4. Disable outbound IP networking inside sandboxed child\n");
        sb.push_str("(deny network-outbound (remote ip))\n");
    }

    // Seatbelt evaluates matching rules with last-rule-wins precedence:
    // placing credential & .env denies last ensures they ALWAYS win even inside allow_dirs!
    sb.push_str("\n;; 5. Unconditionally block sensitive host credentials, .env files, and mcp-gate control plane\n");
    sb.push_str("(deny file-read* file-write*\n");
    sb.push_str("  (regex #\"(^|/)\\.env(\\..+)?$\")\n");

    if let Some(home) = home_dir {
        let mut home_variants = vec![home.to_path_buf()];
        if let Ok(canon) = std::fs::canonicalize(home) {
            if canon != home {
                home_variants.push(canon);
            }
        }

        const SENSITIVE_DIRS: &[&str] = &[
            ".ssh",
            ".aws",
            ".gnupg",
            ".kube",
            ".config/gh",
            ".mcp-gate",
            "Library/Keychains",
        ];
        const SENSITIVE_FILES: &[&str] = &[".docker/config.json", ".netrc", ".npmrc", ".pypirc"];

        for h in &home_variants {
            for rel in SENSITIVE_DIRS {
                let full = h.join(rel);
                let escaped = escape_seatbelt_str(&full.to_string_lossy());
                sb.push_str(&format!("  (subpath \"{escaped}\")\n"));
            }
            for rel in SENSITIVE_FILES {
                let full = h.join(rel);
                let escaped = escape_seatbelt_str(&full.to_string_lossy());
                sb.push_str(&format!("  (literal \"{escaped}\")\n"));
            }
        }
    }
    sb.push_str(")\n");
    sb
}

#[cfg(target_os = "macos")]
fn build_macos_seatbelt_command(
    cmd: &str,
    args: &[String],
    allow_dirs: &[PathBuf],
    no_network: bool,
) -> Result<SandboxedCommand> {
    use std::io::Write;

    let seatbelt_bin = Path::new("/usr/bin/sandbox-exec");
    if !seatbelt_bin.exists() {
        bail!("/usr/bin/sandbox-exec not found on this macOS host");
    }

    let profile_text =
        render_macos_seatbelt_profile(allow_dirs, dirs::home_dir().as_deref(), no_network);
    let mut profile_file = tempfile::Builder::new()
        .prefix("mcp-gate-sandbox-")
        .suffix(".sb")
        .tempfile()
        .context("failed to create temporary Seatbelt profile")?;
    profile_file
        .write_all(profile_text.as_bytes())
        .context("failed to write Seatbelt profile")?;
    profile_file.flush()?;

    let mut command = Command::new(seatbelt_bin);
    command
        .arg("-f")
        .arg(profile_file.path())
        .arg("--")
        .arg(cmd)
        .args(args)
        .env("TMPDIR", "/tmp");

    Ok(SandboxedCommand {
        command,
        _profile_guard: Some(profile_file),
    })
}

#[cfg(target_os = "linux")]
fn build_linux_bwrap_command(
    cmd: &str,
    args: &[String],
    allow_dirs: &[PathBuf],
    no_network: bool,
) -> Result<SandboxedCommand> {
    // Verify bwrap is available on PATH before spawning
    let has_bwrap = std::process::Command::new("bwrap")
        .arg("--version")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok();
    if !has_bwrap {
        bail!(
            "Linux --sandbox requires Bubblewrap (`bwrap`). Install it with `sudo apt install bubblewrap` (Debian/Ubuntu) or `sudo dnf install bubblewrap` (Fedora)."
        );
    }

    let mut command = Command::new("bwrap");
    command
        .arg("--die-with-parent")
        .arg("--ro-bind")
        .arg("/")
        .arg("/")
        .arg("--dev")
        .arg("/dev")
        .arg("--proc")
        .arg("/proc")
        .arg("--tmpfs")
        .arg("/tmp");

    for dir in allow_dirs {
        if dir.exists() {
            command.arg("--bind").arg(dir).arg(dir);
        }
    }

    if let Some(home) = dirs::home_dir() {
        for rel in [".ssh", ".aws", ".gnupg", ".kube", ".config/gh", ".mcp-gate"] {
            let p = home.join(rel);
            if p.is_dir() {
                command.arg("--tmpfs").arg(&p);
            }
        }
        for rel in [".docker/config.json", ".netrc", ".npmrc", ".pypirc"] {
            let p = home.join(rel);
            if p.is_file() {
                command.arg("--ro-bind").arg("/dev/null").arg(&p);
            }
        }
    }

    if no_network {
        command.arg("--unshare-net");
    }

    command.arg("--").arg(cmd).args(args).env("TMPDIR", "/tmp");

    Ok(SandboxedCommand {
        command,
        _profile_guard: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seatbelt_profile_escapes_paths_and_blocks_credentials() {
        let profile = render_macos_seatbelt_profile(
            &[PathBuf::from("/Users/alice/my \"repo\"")],
            Some(Path::new("/Users/alice")),
            true,
        );
        assert!(profile.contains("(deny file-write* (subpath \"/\"))"));
        assert!(profile.contains("/Users/alice/my \\\"repo\\\""));
        assert!(profile.contains("(deny network-outbound (remote ip))"));
        assert!(profile.contains("/Users/alice/.ssh"));
        assert!(profile.contains("/Users/alice/.mcp-gate"));
        assert!(profile.contains("\\.env"));
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn macos_seatbelt_enforces_workspace_write_and_env_read_isolation() {
        let allowed_dir = tempfile::tempdir().unwrap();
        let blocked_dir = tempfile::tempdir().unwrap();

        let normal_file = allowed_dir.path().join("hello.txt");
        let env_file = allowed_dir.path().join(".env");
        let allowed_write = allowed_dir.path().join("written.txt");
        let blocked_write = blocked_dir.path().join("escaped.txt");

        std::fs::write(&normal_file, "safe-content").unwrap();
        std::fs::write(&env_file, "SECRET_KEY=super_secret_123").unwrap();

        let script = format!(
            r#"
import sys
# 1. Reading normal file in allowed dir must succeed
assert open({normal:?}).read() == "safe-content"
# 2. Writing inside allowed dir must succeed
open({aw:?}, "w").write("ok")
# 3. Reading .env inside allowed dir MUST fail with PermissionError
try:
    open({env:?}).read()
    sys.exit(11)
except PermissionError:
    pass
# 4. Writing outside allowed dir MUST fail with PermissionError
try:
    open({bw:?}, "w").write("pwned")
    sys.exit(12)
except PermissionError:
    pass
print("SANDBOX_VERIFIED")
"#,
            normal = normal_file.to_string_lossy(),
            aw = allowed_write.to_string_lossy(),
            env = env_file.to_string_lossy(),
            bw = blocked_write.to_string_lossy(),
        );

        let cfg = SandboxConfig {
            enabled: true,
            allow_dirs: vec![allowed_dir.path().to_path_buf()],
            no_network: true,
        };
        let mut prepared =
            prepare_sandboxed_command("python3", &["-c".to_string(), script], &cfg).unwrap();
        let output = prepared.command.output().await.unwrap();
        assert!(
            output.status.success(),
            "sandbox test failed: status={:?}, stderr={}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains("SANDBOX_VERIFIED"));
        assert_eq!(std::fs::read_to_string(&allowed_write).unwrap(), "ok");
        assert!(!blocked_write.exists());
    }
}
