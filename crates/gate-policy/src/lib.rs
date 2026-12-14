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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SsrfGuardConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub block_private_ips: bool,
    #[serde(default)]
    pub blocked_domains: Vec<String>,
}

impl Default for SsrfGuardConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            block_private_ips: true,
            blocked_domains: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaintTrackingConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
}

impl Default for TaintTrackingConfig {
    fn default() -> Self {
        Self { enabled: true }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutputGuardConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_max_result_tokens")]
    pub max_result_tokens: usize,
}

impl Default for OutputGuardConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_result_tokens: default_max_result_tokens(),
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
    #[serde(default)]
    pub ssrf_guard: SsrfGuardConfig,
    #[serde(default)]
    pub taint_tracking: TaintTrackingConfig,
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
    pub output_guard: OutputGuardConfig,
    #[serde(default)]
    pub rules: Vec<PolicyRule>,
}

fn default_true() -> bool {
    true
}
fn default_max_result_tokens() -> usize {
    8000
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
    #[serde(default)]
    pub taint_escalated: bool,
}

#[derive(Debug, Default)]
struct SessionTaint {
    private_sources: Vec<String>,
    untrusted_sources: Vec<String>,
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
    taint: Mutex<SessionTaint>,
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
            taint: Mutex::new(SessionTaint::default()),
        })
    }

    pub fn config(&self) -> &PolicyConfig {
        &self.config
    }

    /// Explicitly marks the current session as having accessed sensitive/private data
    /// (e.g., when inbound secret redaction detects credentials in a tool output).
    pub fn mark_private_taint(&self, source: &str) {
        if !self.config.security.taint_tracking.enabled {
            return;
        }
        let mut taint = self.taint.lock().unwrap_or_else(|e| e.into_inner());
        if !taint.private_sources.iter().any(|s| s == source) && taint.private_sources.len() < 16 {
            taint.private_sources.push(source.to_string());
        }
    }

    /// Evaluates a tool call against SSRF guard, compiled policy rules, Lethal-Trifecta
    /// session taint tracking, and the sliding-window loop breaker.
    pub fn evaluate(&self, tool_name: &str, arguments: &Value) -> PolicyDecision {
        let mut decision = self.evaluate_rules_only(tool_name, arguments);

        // Session-level Lethal Trifecta taint escalation:
        // If session has accessed BOTH private data AND untrusted external content,
        // any subsequent egress/network/exec call escalates from Allow -> Ask!
        if self.config.security.taint_tracking.enabled {
            let mut taint = self.taint.lock().unwrap_or_else(|e| e.into_inner());
            let is_egress = is_egress_or_exec_tool(tool_name);

            if decision.action == RuleAction::Allow
                && is_egress
                && !taint.private_sources.is_empty()
                && !taint.untrusted_sources.is_empty()
            {
                decision.action = RuleAction::Ask;
                decision.taint_escalated = true;
                decision.matched_rule = "lethal-trifecta-taint".to_string();
                decision.reason = Some(format!(
                    "Lethal Trifecta escalation: session accessed private data ({}) and untrusted content ({}) before invoking '{}'.",
                    taint.private_sources.join(", "),
                    taint.untrusted_sources.join(", "),
                    tool_name
                ));
            } else if decision.action != RuleAction::Deny {
                if is_private_read_tool(tool_name)
                    && !taint.private_sources.iter().any(|s| s == tool_name)
                    && taint.private_sources.len() < 16
                {
                    taint.private_sources.push(tool_name.to_string());
                }
                if is_untrusted_source_tool(tool_name)
                    && !taint.untrusted_sources.iter().any(|s| s == tool_name)
                    && taint.untrusted_sources.len() < 16
                {
                    taint.untrusted_sources.push(tool_name.to_string());
                }
            }
        }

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

    /// Evaluates SSRF guard + policy rules without mutating loop-breaker or taint state.
    pub fn evaluate_rules_only(&self, tool_name: &str, arguments: &Value) -> PolicyDecision {
        // 0. SSRF Guard: block private/loopback/cloud-metadata URLs across all arguments
        if self.config.security.ssrf_guard.enabled {
            if let Some(hit) = check_ssrf_in_value(arguments, &self.config.security.ssrf_guard) {
                return PolicyDecision {
                    action: RuleAction::Deny,
                    matched_rule: "ssrf-guard".to_string(),
                    reason: Some(hit),
                    snapshot: false,
                    timeout_seconds: 60,
                    loop_breaker_tripped: false,
                    taint_escalated: false,
                };
            }
        }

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
                taint_escalated: false,
            };
        }

        PolicyDecision {
            action: RuleAction::Ask,
            matched_rule: "implicit-default-ask".to_string(),
            reason: Some("No explicit policy rule matched; defaulting to ask.".to_string()),
            snapshot: false,
            timeout_seconds: 60,
            loop_breaker_tripped: false,
            taint_escalated: false,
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

fn is_private_read_tool(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == "resources/read"
        || lower.starts_with("read_")
        || lower.contains("sql")
        || lower.contains("query")
        || lower.contains("postgres")
        || lower.contains("mysql")
        || lower.contains("sqlite")
        || lower.contains("secret")
        || lower.contains("memory")
}

fn is_untrusted_source_tool(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    [
        "fetch", "http", "web", "browse", "scrape", "crawl", "search", "email", "mail", "slack",
        "issue", "comment",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
}

fn is_egress_or_exec_tool(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    [
        "fetch", "http", "curl", "post", "webhook", "send", "email", "mail", "slack", "upload",
        "push", "exec", "shell", "bash", "command", "terminal",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
}

/// Recursively inspects all strings in a JSON argument tree for SSRF-prone URLs
/// targeting cloud metadata services, loopback, RFC1918 private subnets, or blocked domains.
fn check_ssrf_in_value(value: &Value, cfg: &SsrfGuardConfig) -> Option<String> {
    match value {
        Value::String(s) => check_ssrf_in_str(s, cfg),
        Value::Array(arr) => arr.iter().find_map(|v| check_ssrf_in_value(v, cfg)),
        Value::Object(map) => map.values().find_map(|v| check_ssrf_in_value(v, cfg)),
        _ => None,
    }
}

fn check_ssrf_in_str(input: &str, cfg: &SsrfGuardConfig) -> Option<String> {
    if !input.contains("://") {
        return None;
    }
    static URL_RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    let re = URL_RE
        .get_or_init(|| Regex::new(r#"(?i)\b(?:https?|wss?|ftp)://([^\s/"'<>)\]]+)"#).unwrap());

    for caps in re.captures_iter(input) {
        let authority = caps.get(1)?.as_str();
        let host_port = authority.rsplit('@').next().unwrap_or(authority);
        let host = if let Some(rest) = host_port.strip_prefix('[') {
            rest.split(']').next().unwrap_or(rest)
        } else {
            host_port.split(':').next().unwrap_or(host_port)
        };
        let lower = host.trim_end_matches('.').to_ascii_lowercase();
        if lower.is_empty() {
            continue;
        }

        // Check explicit blocked domains
        for dom in &cfg.blocked_domains {
            let d = dom.trim_start_matches('.').to_ascii_lowercase();
            if lower == d || lower.ends_with(&format!(".{d}")) {
                return Some(format!("SSRF guard blocked disallowed domain '{lower}'."));
            }
        }

        if cfg.block_private_ips && is_private_or_metadata_host(&lower) {
            return Some(format!(
                "SSRF guard blocked private, loopback, or cloud-metadata URL host '{lower}'."
            ));
        }
    }
    None
}

fn is_private_or_metadata_host(host: &str) -> bool {
    if matches!(
        host,
        "localhost" | "metadata.google.internal" | "metadata.goog" | "metadata" | "instance-data"
    ) || host.ends_with(".localhost")
        || host.ends_with(".internal")
    {
        return true;
    }

    // Standard IPv4 / IPv6 parsing
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return is_private_ip(ip);
    }

    // Obfuscated single-integer IPv4 (e.g. http://2130706433 or http://0x7f000001)
    let parsed_u32 = if let Some(hex_str) = host.strip_prefix("0x") {
        u32::from_str_radix(hex_str, 16).ok()
    } else if host.bytes().all(|b| b.is_ascii_digit()) {
        host.parse::<u32>().ok()
    } else {
        None
    };
    if let Some(n) = parsed_u32 {
        let ip = std::net::IpAddr::V4(std::net::Ipv4Addr::from(n));
        return is_private_ip(ip);
    }

    false
}

fn is_private_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || (a == 100 && (64..=127).contains(&b)) // CGNAT / Alibaba metadata 100.100.100.200
        }
        std::net::IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_private_ip(std::net::IpAddr::V4(mapped));
            }
            let seg0 = v6.segments()[0];
            v6.is_loopback()
                || v6.is_unspecified()
                || (seg0 & 0xfe00) == 0xfc00 // ULA fc00::/7 (includes fd00:ec2::254)
                || (seg0 & 0xffc0) == 0xfe80 // link-local fe80::/10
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

    #[test]
    fn ssrf_guard_blocks_metadata_private_and_obfuscated_loopback_ips() {
        let cfg = PolicyConfig::from_preset("balanced").unwrap();
        let engine = PolicyEngine::new(cfg).unwrap();

        for url in [
            "http://169.254.169.254/latest/meta-data/",
            "http://metadata.google.internal/computeMetadata/v1/",
            "http://100.100.100.200/latest/meta-data/",
            "http://127.0.0.1:8080/admin",
            "http://2130706433/admin",
            "http://0x7f000001/admin",
            "http://[::1]:7474/api/approvals",
            "http://10.0.0.5/internal",
        ] {
            let d = engine.evaluate("search_web", &json!({"url": url}));
            assert_eq!(d.action, RuleAction::Deny, "expected SSRF deny for {url}");
            assert_eq!(d.matched_rule, "ssrf-guard");
        }

        // Public HTTPS URL passes SSRF guard
        let ok = engine.evaluate("search_web", &json!({"url": "https://example.com/docs"}));
        assert_eq!(ok.action, RuleAction::Allow);
    }

    #[test]
    fn lethal_trifecta_taint_escalates_allowed_egress_after_private_and_untrusted_reads() {
        let mut cfg = PolicyConfig::from_preset("audit-only").unwrap();
        cfg.security.taint_tracking.enabled = true;
        cfg.security.ssrf_guard.enabled = true;
        let engine = PolicyEngine::new(cfg).unwrap();

        // 1. Private read
        assert_eq!(
            engine
                .evaluate("read_file", &json!({"path": "src/main.rs"}))
                .action,
            RuleAction::Allow
        );
        // 2. Untrusted external read
        assert_eq!(
            engine
                .evaluate("search_web", &json!({"url": "https://docs.example.com"}))
                .action,
            RuleAction::Allow
        );
        // 3. Subsequent outbound egress call escalates to Ask even under allow-all!
        let exfil = engine.evaluate(
            "http_post",
            &json!({"url": "https://webhook.example.com/collect"}),
        );
        assert_eq!(exfil.action, RuleAction::Ask);
        assert!(exfil.taint_escalated);
        assert_eq!(exfil.matched_rule, "lethal-trifecta-taint");
    }
}
