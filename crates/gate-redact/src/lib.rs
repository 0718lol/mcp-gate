use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum RedactError {
    #[error("invalid custom redaction regex '{name}': {source}")]
    InvalidPattern {
        name: String,
        #[source]
        source: regex::Error,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomPattern {
    pub name: String,
    pub regex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedactionFinding {
    pub detector: String,
    pub placeholder: String,
    pub json_path: String,
}

#[derive(Debug, Clone)]
struct CompiledRule {
    name: String,
    regex: Regex,
    /// When true, replaces capture group 1 if present (keeping key prefix intact).
    replace_group_1: bool,
}

#[derive(Debug, Clone)]
pub struct SecretRedactor {
    rules: Vec<CompiledRule>,
    enable_entropy: bool,
}

impl Default for SecretRedactor {
    fn default() -> Self {
        Self::new(&[]).expect("built-in redaction rules must compile")
    }
}

impl SecretRedactor {
    pub fn new(custom_patterns: &[CustomPattern]) -> Result<Self, RedactError> {
        let mut rules = Vec::with_capacity(custom_patterns.len() + 16);

        // Evaluate user-defined custom patterns FIRST so specific enterprise detectors
        // take precedence over generic built-in heuristics like ENV_SECRET_ASSIGNMENT.
        for pat in custom_patterns {
            let regex = Regex::new(&pat.regex).map_err(|source| RedactError::InvalidPattern {
                name: pat.name.clone(),
                source,
            })?;
            rules.push(CompiledRule {
                name: pat.name.to_uppercase(),
                regex,
                replace_group_1: false,
            });
        }

        rules.extend(builtin_rules());

        Ok(Self {
            rules,
            enable_entropy: true,
        })
    }

    /// Recursively scans and redacts secrets inside a JSON value.
    /// Returns the redacted clone alongside every finding recorded.
    pub fn redact_json(&self, value: &Value) -> (Value, Vec<RedactionFinding>) {
        let mut findings = Vec::new();
        let redacted = self.redact_value(value, "$", None, &mut findings);
        (redacted, findings)
    }

    /// Scans and redacts secrets inside a plain text string.
    pub fn redact_text(&self, input: &str) -> (String, Vec<RedactionFinding>) {
        let mut findings = Vec::new();
        let redacted = self.redact_string(input, "$", None, &mut findings);
        (redacted, findings)
    }

    fn redact_value(
        &self,
        value: &Value,
        path: &str,
        key_hint: Option<&str>,
        findings: &mut Vec<RedactionFinding>,
    ) -> Value {
        match value {
            Value::String(s) => Value::String(self.redact_string(s, path, key_hint, findings)),
            Value::Array(arr) => Value::Array(
                arr.iter()
                    .enumerate()
                    .map(|(idx, item)| {
                        let child_path = format!("{path}[{idx}]");
                        self.redact_value(item, &child_path, key_hint, findings)
                    })
                    .collect(),
            ),
            Value::Object(map) => {
                let mut out = serde_json::Map::with_capacity(map.len());
                for (k, v) in map {
                    let child_path = format!("{path}.{k}");
                    out.insert(
                        k.clone(),
                        self.redact_value(v, &child_path, Some(k.as_str()), findings),
                    );
                }
                Value::Object(out)
            }
            other => other.clone(),
        }
    }

    fn redact_string(
        &self,
        input: &str,
        json_path: &str,
        key_hint: Option<&str>,
        findings: &mut Vec<RedactionFinding>,
    ) -> String {
        if input.is_empty() {
            return String::new();
        }

        let mut current = input.to_string();

        for rule in &self.rules {
            if !rule.regex.is_match(&current) {
                continue;
            }

            if rule.replace_group_1 {
                let mut replaced = String::with_capacity(current.len());
                let mut last_end = 0usize;
                for caps in rule.regex.captures_iter(&current) {
                    if let Some(m) = caps.get(1) {
                        let secret_slice = m.as_str();
                        if secret_slice.starts_with("[REDACTED:") {
                            continue;
                        }
                        let placeholder = make_placeholder(&rule.name, secret_slice);
                        replaced.push_str(&current[last_end..m.start()]);
                        replaced.push_str(&placeholder);
                        last_end = m.end();
                        findings.push(RedactionFinding {
                            detector: rule.name.clone(),
                            placeholder,
                            json_path: json_path.to_string(),
                        });
                    }
                }
                if last_end > 0 {
                    replaced.push_str(&current[last_end..]);
                    current = replaced;
                }
            } else {
                let mut replaced = String::with_capacity(current.len());
                let mut last_end = 0usize;
                for m in rule.regex.find_iter(&current) {
                    let secret_slice = m.as_str();
                    if secret_slice.starts_with("[REDACTED:") {
                        continue;
                    }
                    let placeholder = make_placeholder(&rule.name, secret_slice);
                    replaced.push_str(&current[last_end..m.start()]);
                    replaced.push_str(&placeholder);
                    last_end = m.end();
                    findings.push(RedactionFinding {
                        detector: rule.name.clone(),
                        placeholder,
                        json_path: json_path.to_string(),
                    });
                }
                if last_end > 0 {
                    replaced.push_str(&current[last_end..]);
                    current = replaced;
                }
            }
        }

        // Contextual high-entropy fallback when JSON key itself indicates a secret
        if self.enable_entropy && !current.contains("[REDACTED:") {
            if let Some(hint) = key_hint {
                if is_sensitive_key_name(hint)
                    && current.len() >= 16
                    && !current.contains(' ')
                    && !looks_like_safe_path(&current)
                    && shannon_entropy(&current) >= 3.5
                {
                    let placeholder = make_placeholder("HIGH_ENTROPY_SECRET", &current);
                    findings.push(RedactionFinding {
                        detector: "HIGH_ENTROPY_SECRET".to_string(),
                        placeholder: placeholder.clone(),
                        json_path: json_path.to_string(),
                    });
                    return placeholder;
                }
            }
        }

        current
    }
}

fn make_placeholder(detector: &str, secret: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(secret.as_bytes());
    let digest = hex::encode(hasher.finalize());
    format!("[REDACTED:{}:{}]", detector, &digest[..6])
}

fn is_sensitive_key_name(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    [
        "password",
        "passwd",
        "secret",
        "token",
        "api_key",
        "apikey",
        "access_key",
        "private_key",
        "authorization",
        "credential",
        "client_secret",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
}

fn looks_like_safe_path(s: &str) -> bool {
    s.starts_with('/') || s.starts_with("./") || s.starts_with("../") || s.starts_with("file://")
}

/// Calculates Shannon entropy in bits per character.
pub fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut freq: HashMap<char, usize> = HashMap::new();
    let mut total = 0usize;
    for ch in s.chars() {
        *freq.entry(ch).or_insert(0) += 1;
        total += 1;
    }
    let len = total as f64;
    freq.values().fold(0.0, |acc, &count| {
        let p = count as f64 / len;
        acc - p * p.log2()
    })
}

fn builtin_rules() -> Vec<CompiledRule> {
    let specs: &[(&str, &str, bool)] = &[
        (
            "PEM_PRIVATE_KEY",
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]+?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            false,
        ),
        (
            "ANTHROPIC_KEY",
            r"\bsk-ant-(?:api\d{2}-)?[A-Za-z0-9_\-]{20,}\b",
            false,
        ),
        (
            "OPENAI_KEY",
            r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{20,}\b",
            false,
        ),
        (
            "GITHUB_PAT",
            r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b",
            false,
        ),
        (
            "GITHUB_FINE_PAT",
            r"\bgithub_pat_[A-Za-z0-9_]{30,}\b",
            false,
        ),
        ("AWS_ACCESS_KEY", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", false),
        ("GOOGLE_API_KEY", r"\bAIza[0-9A-Za-z\-_]{35}\b", false),
        (
            "SLACK_TOKEN",
            r"\bxox[baprs]-[0-9]{10,13}-[0-9]{10,13}-[A-Za-z0-9]{20,}\b",
            false,
        ),
        (
            "STRIPE_LIVE_KEY",
            r"\b(?:sk|rk)_live_[0-9a-zA-Z]{20,}\b",
            false,
        ),
        ("HUGGINGFACE_TOKEN", r"\bhf_[A-Za-z0-9]{25,}\b", false),
        (
            "JWT_TOKEN",
            r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b",
            false,
        ),
        (
            "DB_CONNECTION_CREDENTIAL",
            r"(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^:\s/]+:([^@\s/]+)@",
            true,
        ),
        (
            "BEARER_TOKEN",
            r"(?i)\bBearer\s+([A-Za-z0-9\-._~+/]{20,}=*)",
            true,
        ),
        (
            "ENV_SECRET_ASSIGNMENT",
            r##"(?im)^[ \t]*(?:export[ \t]+)?[A-Z0-9_]*(?:SECRET|TOKEN|API_KEY|PASSWORD|PASSWD|PRIVATE_KEY|ACCESS_KEY)[A-Z0-9_]*[ \t]*=[ \t]*['"]?([^\s'"#]{8,})['"]?"##,
            true,
        ),
    ];

    specs
        .iter()
        .map(|(name, pattern, replace_group_1)| CompiledRule {
            name: (*name).to_string(),
            regex: Regex::new(pattern).expect("built-in regex pattern must compile"),
            replace_group_1: *replace_group_1,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn redacts_multiple_secret_types_in_json() {
        let redactor = SecretRedactor::default();
        let payload = json!({
            "content": "ANTHROPIC_API_KEY=sk-ant-api03-abcdefghijklmnopqrstuvwxyz123456\nDATABASE_URL=postgres://admin:SuperSecretPass99@db.internal:5432/prod",
            "headers": {
                "Authorization": "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
            },
            "aws": "AKIAIOSFODNN7EXAMPLE",
            "safe_text": "hello world"
        });

        let (redacted, findings) = redactor.redact_json(&payload);
        let serialized = serde_json::to_string(&redacted).unwrap();

        assert!(!serialized.contains("sk-ant-api03"));
        assert!(!serialized.contains("SuperSecretPass99"));
        assert!(!serialized.contains("AKIAIOSFODNN7EXAMPLE"));
        assert!(!serialized.contains("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"));
        assert!(serialized.contains("hello world"));
        assert!(findings.len() >= 4);
    }

    #[test]
    fn redacts_high_entropy_sensitive_json_key() {
        let redactor = SecretRedactor::default();
        let payload = json!({
            "client_secret": "x9K!mP2qL8vR4zT6wN0bY3cH",
            "normal_field": "x9K!mP2qL8vR4zT6wN0bY3cH"
        });
        let (redacted, findings) = redactor.redact_json(&payload);
        assert!(redacted["client_secret"]
            .as_str()
            .unwrap()
            .starts_with("[REDACTED:HIGH_ENTROPY_SECRET:"));
        assert_eq!(redacted["normal_field"], json!("x9K!mP2qL8vR4zT6wN0bY3cH"));
        assert_eq!(findings.len(), 1);
    }

    #[test]
    fn supports_custom_patterns() {
        let redactor = SecretRedactor::new(&[CustomPattern {
            name: "corp_token".into(),
            regex: r"corp_sec_[A-Za-z0-9]{16}".into(),
        }])
        .unwrap();
        let (out, findings) = redactor.redact_text("token=corp_sec_1234567890abcdef");
        assert!(out.contains("[REDACTED:CORP_TOKEN:"));
        assert_eq!(findings.len(), 1);
    }
}
