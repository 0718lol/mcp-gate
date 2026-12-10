use anyhow::Result;
use gate_policy::{PolicyConfig, PolicyEngine};
use gate_protocol::{scan_tool_poisoning, McpToolDescriptor};
use gate_redact::SecretRedactor;
use serde_json::json;
use std::time::Instant;

/// Runs a reproducible local micro-benchmark of mcp-gate's hot path (policy + secret redaction + poisoning scan).
pub fn run_bench(iterations: usize) -> Result<()> {
    let mut cfg = PolicyConfig::from_preset("balanced")?;
    cfg.loop_breaker.enabled = false;
    let engine = PolicyEngine::new(cfg)?;
    let redactor = SecretRedactor::default();

    let sample_args = json!({
        "path": "./src/services/payment.rs",
        "content": "fn connect() { let url = \"postgres://app:SuperSecretPass123@db.local:5432/prod\"; let k = \"sk-ant-api03-benchmarkSecretKeyValue9876543210\"; }"
    });
    let sample_tool = McpToolDescriptor {
        name: "read_file".into(),
        description: "Reads a UTF-8 file from the local workspace directory safely.".into(),
        input_schema: json!({"type": "object", "properties": {"path": {"type": "string"}}}),
        fingerprint_sha256: "0".repeat(64),
    };

    // Warmup
    for _ in 0..200 {
        let _ = engine.evaluate_rules_only("write_file", &sample_args);
        let _ = redactor.redact_json(&sample_args);
    }

    let mut policy_ns = Vec::with_capacity(iterations);
    for _ in 0..iterations {
        let t = Instant::now();
        let _ = engine.evaluate_rules_only("write_file", &sample_args);
        policy_ns.push(t.elapsed().as_nanos());
    }

    let mut redact_ns = Vec::with_capacity(iterations);
    for _ in 0..iterations {
        let t = Instant::now();
        let _ = redactor.redact_json(&sample_args);
        redact_ns.push(t.elapsed().as_nanos());
    }

    let mut combined_ns = Vec::with_capacity(iterations);
    for _ in 0..iterations {
        let t = Instant::now();
        let _ = engine.evaluate_rules_only("write_file", &sample_args);
        let _ = redactor.redact_json(&sample_args);
        let _ = scan_tool_poisoning(&sample_tool);
        combined_ns.push(t.elapsed().as_nanos());
    }

    println!("### mcp-gate Local Hot-Path Benchmark ({iterations} iterations)\n");
    println!("| Stage | p50 | p95 | p99 | Throughput |");
    println!("| :--- | ---: | ---: | ---: | ---: |");
    print_row("Policy Evaluation (glob + path norm)", &mut policy_ns);
    print_row("Secret Redaction (14 rules + entropy)", &mut redact_ns);
    print_row("Full Pipeline (policy + redact + scan)", &mut combined_ns);
    Ok(())
}

fn print_row(label: &str, samples: &mut [u128]) {
    samples.sort_unstable();
    let n = samples.len().max(1);
    let p50 = samples[n / 2] as f64 / 1000.0;
    let p95 = samples[(n * 95) / 100] as f64 / 1000.0;
    let p99 = samples[(n * 99) / 100] as f64 / 1000.0;
    let total_secs: f64 = samples.iter().sum::<u128>() as f64 / 1_000_000_000.0;
    let ops_sec = (n as f64 / total_secs.max(1e-9)) as u64;
    println!("| {label} | {p50:.1} µs | {p95:.1} µs | {p99:.1} µs | {ops_sec} ops/s |");
}
