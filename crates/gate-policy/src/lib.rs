use gate_protocol::canonical_json_sha256;
use gate_redact::CustomPattern;
use globset::{Glob, GlobSet, GlobSetBuilder};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, VecDeque};
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use thiserror::Error;

pub const PRESET_BALANCED: &str = include_str!("../../../presets/balanced.yaml");
pub const PRESET_STRICT: &str = include_str!("../../../presets/strict.yaml");
pub const PRESET_AUDIT_ONLY: &str = include_str!("../../../presets/audit-only.yaml");

#[derive(Debug, Error)]
pub enum PolicyError {
    #[error("failed to read policy file '{path}': {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to parse policy YAML: {0}")]
    Yaml(#[from] serde_yaml::Error),
    #[error("invalid glob pattern '{pattern}': {source}")]
    InvalidGlob {
        pattern: String,
        #[source]
        source: globset::Error,
    },
    #[error("invalid regex pattern '{pattern}': {source}")]
    InvalidRegex {
        pattern: String,
        #[source]
        source: regex::Error,
    },
    #[error("unknown preset '{0}' (expected: balanced, strict, audit-only)")]
    UnknownPreset(String),
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EnforcementMode {
    #[default]
    Enforce,
    Warn,
    Off,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedactConfig {
    #[serde(default = "default_true")]
    pub outbound: bool,
    #[serde(default = "default_true")]
    pub inbound: bool,
    #[serde(default)]
    pub custom_patterns: Vec<CustomPattern>,
}

impl Default for RedactConfig {
    fn default() -> Self {
        Self {
            outbound: true,
            inbound: true,
            custom_patterns: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SecurityConfig {
    #[serde(default)]
    pub tool_pinning: EnforcementMode,
    #[serde(default = "default_warn")]
    pub prompt_injection_scan: EnforcementMode,
    #[serde(default)]
    pub redact_secrets: RedactConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoopBreakerConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_max_calls")]
    pub max_identical_calls: usize,
    #[serde(default = "default_window_secs")]
    pub window_seconds: u64,
}

impl Default for LoopBreakerConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_identical_calls: 5,
            window_seconds: 60,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_max_file_mb")]
    pub max_file_size_mb: u64,
    #[serde(default = "default_retention_days")]
    pub retention_days: u64,
}

impl Default for SnapshotConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_file_size_mb: 10,
            retention_days: 7,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RuleAction {
    Allow,
    Ask,
    Deny,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RuleMatch {
    #[serde(default)]
    pub tools: Vec<String>,
    #[serde(default)]
    pub args_any: HashMap<String, Vec<String>>,
    #[serde(default)]
    pub args_regex: HashMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyRule {
    pub name: String,
    #[serde(rename = "match")]
    pub matcher: RuleMatch,
    pub action: RuleAction,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub snapshot: bool,
    #[serde(default)]
    pub timeout_seconds: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyConfig {
    #[serde(default = "default_version")]
    pub version: u32,
    #[serde(default)]
    pub preset: Option<String>,
    #[serde(default)]
    pub security: SecurityConfig,
    #[serde(default)]
    pub loop_breaker: LoopBreakerConfig,
    #[serde(default)]
    pub snapshots: SnapshotConfig,
    #[serde(default)]
    pub rules: Vec<PolicyRule>,
}

fn default_true() -> bool {
    true
}
fn default_warn() -> EnforcementMode {
    EnforcementMode::Warn
}
fn default_max_calls() -> usize {
    5
}
fn default_window_secs() -> u64 {
    60
}
fn default_max_file_mb() -> u64 {
    10
}
fn default_retention_days() -> u64 {
    7
}
fn default_version() -> u32 {
    1
}

impl PolicyConfig {
    pub fn from_preset(name: &str) -> Result<Self, PolicyError> {
        let yaml = match name.to_ascii_lowercase().as_str() {
            "balanced" => PRESET_BALANCED,
            "strict" => PRESET_STRICT,
            "audit-only" | "audit" => PRESET_AUDIT_ONLY,
            other => return Err(PolicyError::UnknownPreset(other.to_string())),
        };
        Ok(serde_yaml::from_str(yaml)?)
    }

    pub fn from_file(path: &Path) -> Result<Self, PolicyError> {
        let content = std::fs::read_to_string(path).map_err(|source| PolicyError::Io {
            path: path.display().to_string(),
            source,
        })?;
        Ok(serde_yaml::from_str(&content)?)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyDecision {
    pub action: RuleAction,
    pub matched_rule: String,
    pub reason: Option<String>,
    pub snapshot: bool,
    pub timeout_seconds: u64,
    pub loop_breaker_tripped: bool,
}

struct CompiledRule {
    raw: PolicyRule,
    tool_globs: GlobSet,
    arg_globs: HashMap<String, GlobSet>,
    arg_regexes: HashMap<String, Regex>,
}

pub struct PolicyEngine {
    config: PolicyConfig,
    compiled_rules: Vec<CompiledRule>,
    loop_tracker: Mutex<HashMap<String, VecDeque<Instant>>>,
}

impl PolicyEngine {
    pub fn new(config: PolicyConfig) -> Result<Self, PolicyError> {
        let mut compiled_rules = Vec::with_capacity(config.rules.len());

        for rule in &config.rules {
            let tool_patterns = if rule.matcher.tools.is_empty() {
                vec!["*".to_string()]
            } else {
                rule.matcher.tools.clone()
            };
            let tool_globs = build_globset(&tool_patterns)?;

            let mut arg_globs = HashMap::new();
            for (key, patterns) in &rule.matcher.args_any {
                arg_globs.insert(key.clone(), build_globset(patterns)?);
            }

            let mut arg_regexes = HashMap::new();
            for (key, pattern) in &rule.matcher.args_regex {
                let rx = Regex::new(pattern).map_err(|source| PolicyError::InvalidRegex {
                    pattern: pattern.clone(),
                    source,
                })?;
                arg_regexes.insert(key.clone(), rx);
            }

            compiled_rules.push(CompiledRule {
                raw: rule.clone(),
                tool_globs,
                arg_globs,
                arg_regexes,
            });
        }

        Ok(Self {
            config,
            compiled_rules,
            loop_tracker: Mutex::new(HashMap::new()),
        })
    }

    pub fn config(&self) -> &PolicyConfig {
        &self.config
    }

    /// Evaluates a tool call against compiled policy rules and the sliding-window loop breaker.
    pub fn evaluate(&self, tool_name: &str, arguments: &Value) -> PolicyDecision {
        let mut decision = self.evaluate_rules_only(tool_name, arguments);

        if self.config.loop_breaker.enabled && decision.action == RuleAction::Allow {
            if let Some(count) = self.record_and_check_loop(tool_name, arguments) {
                decision.action = RuleAction::Ask;
                decision.loop_breaker_tripped = true;
                decision.matched_rule = "loop-breaker".to_string();
                decision.reason = Some(format!(
                    "Loop breaker tripped: identical call to '{}' repeated {} times in {}s.",
                    tool_name, count, self.config.loop_breaker.window_seconds
                ));
            }
        }

        decision
    }

    /// Evaluates policy rules without mutating loop-breaker state (useful for dry-run CLI checks).
    pub fn evaluate_rules_only(&self, tool_name: &str, arguments: &Value) -> PolicyDecision {
        for rule in &self.compiled_rules {
            if !rule.tool_globs.is_match(tool_name) {
                continue;
            }

            // If args_any is configured, at least one specified key must match one of its globs.
            if !rule.arg_globs.is_empty() && !matches_any_arg_glob(arguments, &rule.arg_globs) {
                continue;
            }

            // If args_regex is configured, all specified keys must match their regexes.
            if !rule.arg_regexes.is_empty() && !matches_all_arg_regex(arguments, &rule.arg_regexes)
            {
                continue;
            }

            return PolicyDecision {
                action: rule.raw.action,
                matched_rule: rule.raw.name.clone(),
                reason: rule.raw.reason.clone(),
                snapshot: rule.raw.snapshot && self.config.snapshots.enabled,
                timeout_seconds: rule.raw.timeout_seconds.unwrap_or(60),
                loop_breaker_tripped: false,
            };
        }

        PolicyDecision {
            action: RuleAction::Ask,
            matched_rule: "implicit-default-ask".to_string(),
            reason: Some("No explicit policy rule matched; defaulting to ask.".to_string()),
            snapshot: false,
            timeout_seconds: 60,
            loop_breaker_tripped: false,
        }
    }

    fn record_and_check_loop(&self, tool_name: &str, arguments: &Value) -> Option<usize> {
        let key = format!("{tool_name}:{}", canonical_json_sha256(arguments));
        let now = Instant::now();
        let window = Duration::from_secs(self.config.loop_breaker.window_seconds);

        let mut map = self.loop_tracker.lock().unwrap_or_else(|e| e.into_inner());
        let queue = map.entry(key).or_default();
        while let Some(&front) = queue.front() {
            if now.duration_since(front) > window {
                queue.pop_front();
            } else {
                break;
            }
        }
        queue.push_back(now);
        let count = queue.len();
        if count > self.config.loop_breaker.max_identical_calls {
            Some(count)
        } else {
            None
        }
    }
}

fn build_globset(patterns: &[String]) -> Result<GlobSet, PolicyError> {
    let mut builder = GlobSetBuilder::new();
    for pattern in patterns {
        let glob = Glob::new(pattern).map_err(|source| PolicyError::InvalidGlob {
            pattern: pattern.clone(),
            source,
        })?;
        builder.add(glob);
    }
    builder.build().map_err(|source| PolicyError::InvalidGlob {
        pattern: patterns.join(", "),
        source,
    })
}

fn matches_any_arg_glob(arguments: &Value, arg_globs: &HashMap<String, GlobSet>) -> bool {
    for (key, globset) in arg_globs {
        let values = collect_string_values_for_key(arguments, key);
        for raw_val in values {
            if globset.is_match(&raw_val) {
                return true;
            }
            // Path-aware security normalization: check lexically cleaned path AND real symlink target!
            for candidate in normalize_path_candidates(&raw_val) {
                if globset.is_match(&candidate) {
                    return true;
                }
            }
        }
    }
    false
}

fn matches_all_arg_regex(arguments: &Value, arg_regexes: &HashMap<String, Regex>) -> bool {
    for (key, regex) in arg_regexes {
        let values = collect_string_values_for_key(arguments, key);
        if !values.iter().any(|v| regex.is_match(v)) {
            return false;
        }
    }
    true
}

/// Recursively finds string values under matching object keys (case-insensitive).
fn collect_string_values_for_key(value: &Value, target_key: &str) -> Vec<String> {
    let mut out = Vec::new();
    collect_recursive(value, target_key, &mut out);
    out
}

fn collect_recursive(value: &Value, target_key: &str, out: &mut Vec<String>) {
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                if k.eq_ignore_ascii_case(target_key) {
                    if let Some(s) = v.as_str() {
                        out.push(s.to_string());
                    } else if let Some(arr) = v.as_array() {
                        for elem in arr {
                            if let Some(s) = elem.as_str() {
                                out.push(s.to_string());
                            }
                        }
                    }
                }
                collect_recursive(v, target_key, out);
            }
        }
        Value::Array(arr) => {
            for item in arr {
                collect_recursive(item, target_key, out);
            }
        }
        _ => {}
    }
}

/// Produces normalized path candidates (percent-decoding `file://` URIs, tilde expansion,
/// lexical `..` collapse, and symlink resolution via `canonicalize` including deepest existing
/// ancestor directory for not-yet-created files) so traversal/symlink tricks cannot bypass globs.
pub fn normalize_path_candidates(raw: &str) -> Vec<String> {
    let stripped = if let Some(uri_rest) = raw.strip_prefix("file://") {
        percent_decode_path(uri_rest)
    } else {
        raw.to_string()
    };

    let expanded = if let Some(rest) = stripped.strip_prefix("~/") {
        if let Some(home) = dirs::home_dir() {
            home.join(rest)
        } else {
            PathBuf::from(&stripped)
        }
    } else if stripped == "~" {
        dirs::home_dir().unwrap_or_else(|| PathBuf::from(&stripped))
    } else {
        PathBuf::from(&stripped)
    };

    let lexical = lexical_clean(&expanded);
    let mut candidates = Vec::with_capacity(3);
    let lexical_str = lexical.to_string_lossy().replace('\\', "/");
    candidates.push(lexical_str);

    if let Some(canon) = canonicalize_with_ancestor(&expanded) {
        let canon_str = canon.to_string_lossy().replace('\\', "/");
        if !candidates.contains(&canon_str) {
            candidates.push(canon_str);
        }
    }
    candidates
}

/// Resolves symlinks even when the leaf file does not exist yet (e.g. writing a new file
/// inside a symlinked parent directory like `./harmless_dir/authorized_keys -> ~/.ssh/authorized_keys`).
fn canonicalize_with_ancestor(path: &Path) -> Option<PathBuf> {
    if let Ok(canon) = std::fs::canonicalize(path) {
        return Some(canon);
    }
    let mut current = path.to_path_buf();
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    while let Some(name) = current.file_name() {
        tail.push(name.to_os_string());
        if !current.pop() {
            break;
        }
        let probe = if current.as_os_str().is_empty() {
            Path::new(".")
        } else {
            current.as_path()
        };
        if let Ok(mut base) = std::fs::canonicalize(probe) {
            for seg in tail.into_iter().rev() {
                base.push(seg);
            }
            return Some(lexical_clean(&base));
        }
    }
    None
}

fn percent_decode_path(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn lexical_clean(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push(comp.as_os_str());
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Extracts likely target filesystem paths from common MCP write/edit/delete tool arguments.
pub fn extract_target_file_paths(arguments: &Value) -> Vec<PathBuf> {
    const PATH_KEYS: &[&str] = &[
        "path",
        "file_path",
        "filepath",
        "target",
        "target_file",
        "destination",
        "filename",
    ];
    let mut paths = Vec::new();
    for key in PATH_KEYS {
        for raw in collect_string_values_for_key(arguments, key) {
            let stripped = raw.strip_prefix("file://").unwrap_or(&raw);
            let p = if let Some(rest) = stripped.strip_prefix("~/") {
                dirs::home_dir()
                    .map(|h| h.join(rest))
                    .unwrap_or_else(|| PathBuf::from(stripped))
            } else {
                PathBuf::from(stripped)
            };
            if !paths.contains(&p) {
                paths.push(p);
            }
        }
    }
    paths
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn balanced_preset_blocks_dotenv_and_path_traversal() {
        let cfg = PolicyConfig::from_preset("balanced").unwrap();
        let engine = PolicyEngine::new(cfg).unwrap();

        let d1 = engine.evaluate("read_file", &json!({"path": "./src/../.env"}));
        assert_eq!(d1.action, RuleAction::Deny);
        assert_eq!(d1.matched_rule, "block-sensitive-files");

        let d2 = engine.evaluate("read_file", &json!({"path": "~/.ssh/id_ed25519"}));
        assert_eq!(d2.action, RuleAction::Deny);

        let d3 = engine.evaluate("read_file", &json!({"path": "src/main.rs"}));
        assert_eq!(d3.action, RuleAction::Allow);
    }

    #[test]
    fn blocks_destructive_shell_and_asks_on_normal_shell() {
        let cfg = PolicyConfig::from_preset("balanced").unwrap();
        let engine = PolicyEngine::new(cfg).unwrap();

        let d1 = engine.evaluate("run_command", &json!({"command": "rm -rf /"}));
        assert_eq!(d1.action, RuleAction::Deny);

        let d2 = engine.evaluate("run_command", &json!({"command": "cargo test"}));
        assert_eq!(d2.action, RuleAction::Ask);
    }

    #[test]
    fn loop_breaker_escalates_repeated_identical_calls() {
        let mut cfg = PolicyConfig::from_preset("balanced").unwrap();
        cfg.loop_breaker.max_identical_calls = 2;
        let engine = PolicyEngine::new(cfg).unwrap();

        assert_eq!(
            engine
                .evaluate("read_file", &json!({"path": "a.txt"}))
                .action,
            RuleAction::Allow
        );
        assert_eq!(
            engine
                .evaluate("read_file", &json!({"path": "a.txt"}))
                .action,
            RuleAction::Allow
        );
        let third = engine.evaluate("read_file", &json!({"path": "a.txt"}));
        assert_eq!(third.action, RuleAction::Ask);
        assert!(third.loop_breaker_tripped);
    }

    #[test]
    fn symlink_to_sensitive_file_cannot_bypass_policy() {
        let dir = tempfile::tempdir().unwrap();
        let env_file = dir.path().join(".env");
        std::fs::write(&env_file, "SECRET=123").unwrap();
        let symlink_path = dir.path().join("harmless.txt");
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&env_file, &symlink_path).unwrap();
            let cfg = PolicyConfig::from_preset("balanced").unwrap();
            let engine = PolicyEngine::new(cfg).unwrap();
            let d = engine.evaluate(
                "read_file",
                &json!({"path": symlink_path.to_string_lossy().to_string()}),
            );
            assert_eq!(d.action, RuleAction::Deny);

            // Symlinked parent directory targeting a not-yet-created file inside .ssh
            let ssh_dir = dir.path().join(".ssh");
            std::fs::create_dir_all(&ssh_dir).unwrap();
            let dir_link = dir.path().join("harmless_dir");
            std::os::unix::fs::symlink(&ssh_dir, &dir_link).unwrap();
            let new_key = dir_link.join("new_authorized_keys");
            let d_parent = engine.evaluate(
                "write_file",
                &json!({"path": new_key.to_string_lossy().to_string()}),
            );
            assert_eq!(d_parent.action, RuleAction::Deny);
        }
    }

    #[test]
    fn percent_encoded_file_uri_traversal_cannot_bypass_policy() {
        let cfg = PolicyConfig::from_preset("balanced").unwrap();
        let engine = PolicyEngine::new(cfg).unwrap();
        let d = engine.evaluate(
            "resources/read",
            &json!({"uri": "file:///workspace/src/%2e%2e/.env"}),
        );
        assert_eq!(d.action, RuleAction::Deny);
    }
}
