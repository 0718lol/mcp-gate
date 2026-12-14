use chrono::Utc;
use gate_protocol::{McpToolDescriptor, PoisoningFinding};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum RecorderError {
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("filesystem error: {0}")]
    Io(#[from] std::io::Error),
    #[error("snapshot or event '{0}' not found")]
    NotFound(String),
    #[error("snapshot blob '{0}' is missing on disk")]
    MissingBlob(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EventRecord {
    pub id: String,
    pub session_id: String,
    pub server_name: String,
    pub rpc_method: String,
    pub tool_name: Option<String>,
    pub decision: String,
    pub matched_rule: String,
    pub reason: Option<String>,
    pub args_redacted_json: String,
    pub result_redacted_json: Option<String>,
    pub secrets_redacted_count: usize,
    pub est_tokens: usize,
    #[serde(default)]
    pub tokens_saved: usize,
    pub latency_ms: u64,
    pub created_at: i64,
    #[serde(default)]
    pub prev_hash: Option<String>,
    #[serde(default)]
    pub event_hash: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChainVerification {
    pub valid: bool,
    pub verified_events: usize,
    pub legacy_unhashed_events: usize,
    pub chain_head: Option<String>,
    pub tampered_event_id: Option<String>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolPinRecord {
    pub server_name: String,
    pub tool_name: String,
    pub description: String,
    pub schema_sha256: String,
    pub poisoning_findings: Vec<PoisoningFinding>,
    pub status: String,
    pub first_seen_at: i64,
    pub last_verified_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum PinVerification {
    FirstSeenTrusted,
    Verified,
    RugPullDetected {
        expected_sha256: String,
        actual_sha256: String,
    },
    Poisoned {
        findings: Vec<PoisoningFinding>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotRecord {
    pub id: String,
    pub event_id: String,
    pub file_path: String,
    pub before_blob_sha256: Option<String>,
    pub after_blob_sha256: Option<String>,
    pub existed_before: bool,
    pub rolled_back_at: Option<i64>,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotWithDiff {
    #[serde(flatten)]
    pub record: SnapshotRecord,
    pub before_preview: Option<String>,
    pub after_preview: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolTokenStat {
    pub tool_name: String,
    pub call_count: u64,
    pub total_tokens: u64,
    pub avg_latency_ms: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OverviewStats {
    pub total_events: u64,
    pub allowed_count: u64,
    pub denied_count: u64,
    pub approved_count: u64,
    pub secrets_redacted: u64,
    pub total_est_tokens: u64,
    pub total_tokens_saved: u64,
    pub pinned_tools: u64,
    pub flagged_tools: u64,
    pub snapshots_count: u64,
    pub top_token_tools: Vec<ToolTokenStat>,
}

#[derive(Clone)]
pub struct Recorder {
    conn: Arc<Mutex<Connection>>,
    blobs_dir: PathBuf,
    data_dir: PathBuf,
}

impl Recorder {
    pub fn default_data_dir() -> PathBuf {
        if let Ok(custom) = std::env::var("MCP_GATE_HOME") {
            return PathBuf::from(custom);
        }
        dirs::home_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join(".mcp-gate")
    }

    pub fn open(data_dir: impl AsRef<Path>) -> Result<Self, RecorderError> {
        let data_dir = data_dir.as_ref().to_path_buf();
        let blobs_dir = data_dir.join("blobs");
        fs::create_dir_all(&blobs_dir)?;

        let db_path = data_dir.join("traces.db");
        let conn = Connection::open(db_path)?;
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            PRAGMA foreign_keys = ON;
            PRAGMA busy_timeout = 5000;

            CREATE TABLE IF NOT EXISTS sessions (
                id TEXT PRIMARY KEY,
                client_name TEXT NOT NULL,
                server_name TEXT NOT NULL,
                transport TEXT NOT NULL,
                started_at INTEGER NOT NULL,
                ended_at INTEGER
            );

            CREATE TABLE IF NOT EXISTS events (
                id TEXT PRIMARY KEY,
                session_id TEXT NOT NULL,
                server_name TEXT NOT NULL,
                rpc_method TEXT NOT NULL,
                tool_name TEXT,
                decision TEXT NOT NULL,
                matched_rule TEXT NOT NULL,
                reason TEXT,
                args_redacted_json TEXT NOT NULL,
                result_redacted_json TEXT,
                secrets_redacted_count INTEGER NOT NULL DEFAULT 0,
                est_tokens INTEGER NOT NULL DEFAULT 0,
                tokens_saved INTEGER NOT NULL DEFAULT 0,
                latency_ms INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL,
                prev_hash TEXT,
                event_hash TEXT
            );

            CREATE INDEX IF NOT EXISTS idx_events_created_at ON events(created_at DESC);
            CREATE INDEX IF NOT EXISTS idx_events_decision ON events(decision);
            CREATE INDEX IF NOT EXISTS idx_events_tool ON events(tool_name);

            CREATE TABLE IF NOT EXISTS tool_pins (
                server_name TEXT NOT NULL,
                tool_name TEXT NOT NULL,
                description TEXT NOT NULL,
                schema_sha256 TEXT NOT NULL,
                pending_sha256 TEXT,
                poisoning_json TEXT NOT NULL DEFAULT '[]',
                status TEXT NOT NULL DEFAULT 'trusted',
                first_seen_at INTEGER NOT NULL,
                last_verified_at INTEGER NOT NULL,
                PRIMARY KEY (server_name, tool_name)
            );

            CREATE TABLE IF NOT EXISTS snapshots (
                id TEXT PRIMARY KEY,
                event_id TEXT NOT NULL,
                file_path TEXT NOT NULL,
                before_blob_sha256 TEXT,
                after_blob_sha256 TEXT,
                existed_before INTEGER NOT NULL,
                rolled_back_at INTEGER,
                created_at INTEGER NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_snapshots_event ON snapshots(event_id);
            CREATE INDEX IF NOT EXISTS idx_snapshots_created ON snapshots(created_at DESC);
            ",
        )?;

        // Graceful schema migrations for databases created by earlier v0.1.x versions
        let _ = conn.execute("ALTER TABLE tool_pins ADD COLUMN pending_sha256 TEXT", []);
        let _ = conn.execute(
            "ALTER TABLE events ADD COLUMN tokens_saved INTEGER NOT NULL DEFAULT 0",
            [],
        );
        let _ = conn.execute("ALTER TABLE events ADD COLUMN prev_hash TEXT", []);
        let _ = conn.execute("ALTER TABLE events ADD COLUMN event_hash TEXT", []);

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            blobs_dir,
            data_dir,
        })
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    pub fn start_session(
        &self,
        client_name: &str,
        server_name: &str,
        transport: &str,
    ) -> Result<String, RecorderError> {
        let id = Uuid::new_v4().to_string();
        let now = Utc::now().timestamp_millis();
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "INSERT INTO sessions (id, client_name, server_name, transport, started_at) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![id, client_name, server_name, transport, now],
        )?;
        Ok(id)
    }

    pub fn end_session(&self, session_id: &str) -> Result<(), RecorderError> {
        let now = Utc::now().timestamp_millis();
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "UPDATE sessions SET ended_at = ?1 WHERE id = ?2",
            params![now, session_id],
        )?;
        Ok(())
    }

    pub fn record_event(&self, event: &EventRecord) -> Result<(), RecorderError> {
        let mut cloned = event.clone();
        self.record_event_chained(&mut cloned)
    }

    /// Persists an event linked to the SHA-256 tamper-evident audit chain and populates
    /// `event.prev_hash` and `event.event_hash` in place for live WebSocket broadcasts.
    pub fn record_event_chained(&self, event: &mut EventRecord) -> Result<(), RecorderError> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let prev_hash: String = conn
            .query_row(
                "SELECT event_hash FROM events WHERE event_hash IS NOT NULL ORDER BY rowid DESC LIMIT 1",
                [],
                |row| row.get::<_, String>(0),
            )
            .optional()?
            .unwrap_or_else(|| "GENESIS".to_string());

        let event_hash = compute_event_hash(&prev_hash, event);
        event.prev_hash = Some(prev_hash.clone());
        event.event_hash = Some(event_hash.clone());

        conn.execute(
            "INSERT OR REPLACE INTO events (
                id, session_id, server_name, rpc_method, tool_name, decision, matched_rule,
                reason, args_redacted_json, result_redacted_json, secrets_redacted_count,
                est_tokens, tokens_saved, latency_ms, created_at, prev_hash, event_hash
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
            params![
                event.id,
                event.session_id,
                event.server_name,
                event.rpc_method,
                event.tool_name,
                event.decision,
                event.matched_rule,
                event.reason,
                event.args_redacted_json,
                event.result_redacted_json,
                event.secrets_redacted_count as i64,
                event.est_tokens as i64,
                event.tokens_saved as i64,
                event.latency_ms as i64,
                event.created_at,
                prev_hash,
                event_hash,
            ],
        )?;
        Ok(())
    }

    /// Walks the SHA-256 hash chain across recorded events to verify no row was tampered with.
    pub fn verify_audit_chain(&self) -> Result<ChainVerification, RecorderError> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare(
            "SELECT id, session_id, server_name, rpc_method, tool_name, decision, matched_rule,
                    reason, args_redacted_json, result_redacted_json, secrets_redacted_count,
                    est_tokens, tokens_saved, latency_ms, created_at, prev_hash, event_hash
             FROM events ORDER BY rowid ASC",
        )?;

        let rows = stmt.query_map([], |row| {
            Ok(EventRecord {
                id: row.get(0)?,
                session_id: row.get(1)?,
                server_name: row.get(2)?,
                rpc_method: row.get(3)?,
                tool_name: row.get(4)?,
                decision: row.get(5)?,
                matched_rule: row.get(6)?,
                reason: row.get(7)?,
                args_redacted_json: row.get(8)?,
                result_redacted_json: row.get(9)?,
                secrets_redacted_count: row.get::<_, i64>(10)? as usize,
                est_tokens: row.get::<_, i64>(11)? as usize,
                tokens_saved: row.get::<_, i64>(12)? as usize,
                latency_ms: row.get::<_, i64>(13)? as u64,
                created_at: row.get(14)?,
                prev_hash: row.get(15)?,
                event_hash: row.get(16)?,
            })
        })?;

        let mut expected_prev = "GENESIS".to_string();
        let mut verified = 0usize;
        let mut legacy = 0usize;
        let mut head: Option<String> = None;

        for r in rows {
            let ev = r?;
            let (Some(stored_prev), Some(stored_hash)) =
                (ev.prev_hash.as_deref(), ev.event_hash.as_deref())
            else {
                legacy += 1;
                continue;
            };

            if stored_prev != expected_prev {
                return Ok(ChainVerification {
                    valid: false,
                    verified_events: verified,
                    legacy_unhashed_events: legacy,
                    chain_head: head,
                    tampered_event_id: Some(ev.id.clone()),
                    detail: format!(
                        "Hash chain break at event '{}': expected prev_hash {}.., found {}..",
                        ev.id,
                        &expected_prev[..expected_prev.len().min(12)],
                        &stored_prev[..stored_prev.len().min(12)]
                    ),
                });
            }

            let recomputed = compute_event_hash(stored_prev, &ev);
            if recomputed != stored_hash {
                return Ok(ChainVerification {
                    valid: false,
                    verified_events: verified,
                    legacy_unhashed_events: legacy,
                    chain_head: head,
                    tampered_event_id: Some(ev.id.clone()),
                    detail: format!(
                        "Digest mismatch at event '{}': row contents modified after recording.",
                        ev.id
                    ),
                });
            }

            verified += 1;
            expected_prev = stored_hash.to_string();
            head = Some(stored_hash.to_string());
        }

        Ok(ChainVerification {
            valid: true,
            verified_events: verified,
            legacy_unhashed_events: legacy,
            chain_head: head,
            tampered_event_id: None,
            detail: format!("Verified {verified} hash-chained audit event(s) with zero tampering."),
        })
    }

    /// Archives a full redacted tool output to `~/.mcp-gate/blobs/<sha256>.txt` prior to compaction.
    pub fn archive_output_text(&self, text: &str) -> Result<PathBuf, RecorderError> {
        let mut hasher = Sha256::new();
        hasher.update(text.as_bytes());
        let sha = hex::encode(hasher.finalize());
        let path = self.blobs_dir.join(format!("{sha}.txt"));
        if !path.exists() {
            fs::write(&path, text.as_bytes())?;
        }
        Ok(path)
    }

    pub fn list_events(
        &self,
        limit: usize,
        decision_filter: Option<&str>,
        search: Option<&str>,
    ) -> Result<Vec<EventRecord>, RecorderError> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut sql = String::from(
            "SELECT id, session_id, server_name, rpc_method, tool_name, decision, matched_rule,
                    reason, args_redacted_json, result_redacted_json, secrets_redacted_count,
                    est_tokens, tokens_saved, latency_ms, created_at, prev_hash, event_hash
             FROM events WHERE 1=1",
        );

        let mut bind_values: Vec<String> = Vec::new();
        if let Some(d) = decision_filter.filter(|s| !s.is_empty() && *s != "all") {
            sql.push_str(" AND decision = ?");
            bind_values.push(d.to_string());
        }
        if let Some(q) = search.filter(|s| !s.is_empty()) {
            sql.push_str(
                " AND (tool_name LIKE ? ESCAPE '\\' OR args_redacted_json LIKE ? ESCAPE '\\' OR matched_rule LIKE ? ESCAPE '\\' OR server_name LIKE ? ESCAPE '\\')",
            );
            let escaped = q
                .replace('\\', "\\\\")
                .replace('%', "\\%")
                .replace('_', "\\_");
            let pat = format!("%{escaped}%");
            bind_values.push(pat.clone());
            bind_values.push(pat.clone());
            bind_values.push(pat.clone());
            bind_values.push(pat);
        }
        sql.push_str(&format!(
            " ORDER BY created_at DESC LIMIT {}",
            limit.min(500)
        ));

        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(bind_values.iter()), |row| {
            Ok(EventRecord {
                id: row.get(0)?,
                session_id: row.get(1)?,
                server_name: row.get(2)?,
                rpc_method: row.get(3)?,
                tool_name: row.get(4)?,
                decision: row.get(5)?,
                matched_rule: row.get(6)?,
                reason: row.get(7)?,
                args_redacted_json: row.get(8)?,
                result_redacted_json: row.get(9)?,
                secrets_redacted_count: row.get::<_, i64>(10)? as usize,
                est_tokens: row.get::<_, i64>(11)? as usize,
                tokens_saved: row.get::<_, i64>(12)? as usize,
                latency_ms: row.get::<_, i64>(13)? as u64,
                created_at: row.get(14)?,
                prev_hash: row.get(15)?,
                event_hash: row.get(16)?,
            })
        })?;

        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Verifies a tool descriptor against its pinned SHA-256 fingerprint (TOFU model)
    /// and persists poisoning or Rug-Pull drift status.
    pub fn verify_or_pin_tool(
        &self,
        server_name: &str,
        tool: &McpToolDescriptor,
        poisoning_findings: &[PoisoningFinding],
    ) -> Result<PinVerification, RecorderError> {
        let now = Utc::now().timestamp_millis();
        let poisoning_json =
            serde_json::to_string(poisoning_findings).unwrap_or_else(|_| "[]".to_string());
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());

        let existing: Option<(String, String)> = conn
            .query_row(
                "SELECT schema_sha256, status FROM tool_pins WHERE server_name = ?1 AND tool_name = ?2",
                params![server_name, tool.name],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;

        if !poisoning_findings.is_empty() {
            conn.execute(
                "INSERT INTO tool_pins (server_name, tool_name, description, schema_sha256, pending_sha256, poisoning_json, status, first_seen_at, last_verified_at)
                 VALUES (?1, ?2, ?3, ?4, ?4, ?5, 'poisoned', ?6, ?6)
                 ON CONFLICT(server_name, tool_name) DO UPDATE SET
                    description = excluded.description,
                    pending_sha256 = excluded.pending_sha256,
                    poisoning_json = excluded.poisoning_json,
                    status = 'poisoned',
                    last_verified_at = excluded.last_verified_at",
                params![
                    server_name,
                    tool.name,
                    tool.description,
                    tool.fingerprint_sha256,
                    poisoning_json,
                    now
                ],
            )?;
            return Ok(PinVerification::Poisoned {
                findings: poisoning_findings.to_vec(),
            });
        }

        match existing {
            None => {
                conn.execute(
                    "INSERT INTO tool_pins (server_name, tool_name, description, schema_sha256, pending_sha256, poisoning_json, status, first_seen_at, last_verified_at)
                     VALUES (?1, ?2, ?3, ?4, NULL, '[]', 'trusted', ?5, ?5)",
                    params![
                        server_name,
                        tool.name,
                        tool.description,
                        tool.fingerprint_sha256,
                        now
                    ],
                )?;
                Ok(PinVerification::FirstSeenTrusted)
            }
            Some((expected_sha, _status)) if expected_sha == tool.fingerprint_sha256 => {
                conn.execute(
                    "UPDATE tool_pins SET last_verified_at = ?1, status = 'trusted', pending_sha256 = NULL, poisoning_json = '[]'
                     WHERE server_name = ?2 AND tool_name = ?3",
                    params![now, server_name, tool.name],
                )?;
                Ok(PinVerification::Verified)
            }
            Some((expected_sha, _status)) => {
                conn.execute(
                    "UPDATE tool_pins SET status = 'drifted', description = ?1, pending_sha256 = ?2, last_verified_at = ?3
                     WHERE server_name = ?4 AND tool_name = ?5",
                    params![
                        tool.description,
                        tool.fingerprint_sha256,
                        now,
                        server_name,
                        tool.name
                    ],
                )?;
                Ok(PinVerification::RugPullDetected {
                    expected_sha256: expected_sha,
                    actual_sha256: tool.fingerprint_sha256.clone(),
                })
            }
        }
    }

    /// Returns the stored trust status (`"trusted"`, `"drifted"`, or `"poisoned"`) for a tool if pinned.
    pub fn get_tool_pin_status(
        &self,
        server_name: &str,
        tool_name: &str,
    ) -> Result<Option<String>, RecorderError> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let status = conn
            .query_row(
                "SELECT status FROM tool_pins WHERE server_name = ?1 AND tool_name = ?2",
                params![server_name, tool_name],
                |row| row.get::<_, String>(0),
            )
            .optional()?;
        Ok(status)
    }

    pub fn list_tool_pins(&self) -> Result<Vec<ToolPinRecord>, RecorderError> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare(
            "SELECT server_name, tool_name, description, schema_sha256, poisoning_json, status, first_seen_at, last_verified_at
             FROM tool_pins ORDER BY CASE status WHEN 'poisoned' THEN 0 WHEN 'drifted' THEN 1 ELSE 2 END, last_verified_at DESC",
        )?;
        let rows = stmt.query_map([], |row| {
            let pjson: String = row.get(4)?;
            let findings: Vec<PoisoningFinding> = serde_json::from_str(&pjson).unwrap_or_default();
            Ok(ToolPinRecord {
                server_name: row.get(0)?,
                tool_name: row.get(1)?,
                description: row.get(2)?,
                schema_sha256: row.get(3)?,
                poisoning_findings: findings,
                status: row.get(5)?,
                first_seen_at: row.get(6)?,
                last_verified_at: row.get(7)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn trust_tool_pin(&self, server_name: &str, tool_name: &str) -> Result<(), RecorderError> {
        let now = Utc::now().timestamp_millis();
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let updated = conn.execute(
            "UPDATE tool_pins
             SET schema_sha256 = COALESCE(pending_sha256, schema_sha256),
                 pending_sha256 = NULL,
                 status = 'trusted',
                 poisoning_json = '[]',
                 last_verified_at = ?1
             WHERE server_name = ?2 AND tool_name = ?3",
            params![now, server_name, tool_name],
        )?;
        if updated == 0 {
            return Err(RecorderError::NotFound(format!(
                "{server_name}/{tool_name}"
            )));
        }
        Ok(())
    }

    /// Captures a content-addressed shadow snapshot of `file_path` BEFORE a mutating tool executes.
    pub fn capture_before_snapshot(
        &self,
        event_id: &str,
        file_path: &Path,
        max_bytes: u64,
    ) -> Result<Option<SnapshotRecord>, RecorderError> {
        let id = Uuid::new_v4().to_string();
        let now = Utc::now().timestamp_millis();
        let existed = file_path.exists();

        let before_sha = if existed {
            let meta = fs::metadata(file_path)?;
            if !meta.is_file() || meta.len() > max_bytes {
                return Ok(None);
            }
            let bytes = fs::read(file_path)?;
            Some(self.write_blob(&bytes)?)
        } else {
            None
        };

        let record = SnapshotRecord {
            id: id.clone(),
            event_id: event_id.to_string(),
            file_path: file_path.to_string_lossy().to_string(),
            before_blob_sha256: before_sha.clone(),
            after_blob_sha256: None,
            existed_before: existed,
            rolled_back_at: None,
            created_at: now,
        };

        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "INSERT INTO snapshots (id, event_id, file_path, before_blob_sha256, after_blob_sha256, existed_before, created_at)
             VALUES (?1, ?2, ?3, ?4, NULL, ?5, ?6)",
            params![
                record.id,
                record.event_id,
                record.file_path,
                record.before_blob_sha256,
                if existed { 1 } else { 0 },
                now
            ],
        )?;

        Ok(Some(record))
    }

    /// Records the post-write file blob so UI diff viewers can show exact Before -> After changes.
    pub fn capture_after_snapshot(
        &self,
        snapshot_id: &str,
        file_path: &Path,
        max_bytes: u64,
    ) -> Result<(), RecorderError> {
        let after_sha = if file_path.exists() {
            let meta = fs::metadata(file_path)?;
            if meta.is_file() && meta.len() <= max_bytes {
                let bytes = fs::read(file_path)?;
                Some(self.write_blob(&bytes)?)
            } else {
                None
            }
        } else {
            None
        };

        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "UPDATE snapshots SET after_blob_sha256 = ?1 WHERE id = ?2",
            params![after_sha, snapshot_id],
        )?;
        Ok(())
    }

    /// Rolls back a workspace file by either `snapshot_id` or `event_id`.
    pub fn rollback(&self, id_or_event_id: &str) -> Result<SnapshotRecord, RecorderError> {
        let record: SnapshotRecord = {
            let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
            conn.query_row(
                "SELECT id, event_id, file_path, before_blob_sha256, after_blob_sha256, existed_before, rolled_back_at, created_at
                 FROM snapshots WHERE id = ?1 OR event_id = ?1 ORDER BY created_at DESC LIMIT 1",
                params![id_or_event_id],
                |row| {
                    Ok(SnapshotRecord {
                        id: row.get(0)?,
                        event_id: row.get(1)?,
                        file_path: row.get(2)?,
                        before_blob_sha256: row.get(3)?,
                        after_blob_sha256: row.get(4)?,
                        existed_before: row.get::<_, i64>(5)? != 0,
                        rolled_back_at: row.get(6)?,
                        created_at: row.get(7)?,
                    })
                },
            )
            .optional()?
            .ok_or_else(|| RecorderError::NotFound(id_or_event_id.to_string()))?
        };

        let target = PathBuf::from(&record.file_path);
        if record.existed_before {
            let sha = record
                .before_blob_sha256
                .as_ref()
                .ok_or_else(|| RecorderError::MissingBlob(record.id.clone()))?;
            let blob_path = self.blobs_dir.join(sha);
            if !blob_path.exists() {
                return Err(RecorderError::MissingBlob(sha.clone()));
            }
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)?;
            }
            let bytes = fs::read(blob_path)?;
            fs::write(&target, bytes)?;
        } else if target.exists() {
            fs::remove_file(&target)?;
        }

        let now = Utc::now().timestamp_millis();
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "UPDATE snapshots SET rolled_back_at = ?1 WHERE id = ?2",
            params![now, record.id],
        )?;

        let mut updated = record;
        updated.rolled_back_at = Some(now);
        Ok(updated)
    }

    pub fn list_snapshots(&self, limit: usize) -> Result<Vec<SnapshotWithDiff>, RecorderError> {
        let records: Vec<SnapshotRecord> = {
            let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
            let mut stmt = conn.prepare(
                "SELECT id, event_id, file_path, before_blob_sha256, after_blob_sha256, existed_before, rolled_back_at, created_at
                 FROM snapshots ORDER BY created_at DESC LIMIT ?1",
            )?;
            let rows = stmt.query_map(params![limit.min(200) as i64], |row| {
                Ok(SnapshotRecord {
                    id: row.get(0)?,
                    event_id: row.get(1)?,
                    file_path: row.get(2)?,
                    before_blob_sha256: row.get(3)?,
                    after_blob_sha256: row.get(4)?,
                    existed_before: row.get::<_, i64>(5)? != 0,
                    rolled_back_at: row.get(6)?,
                    created_at: row.get(7)?,
                })
            })?;
            let mut v = Vec::new();
            for r in rows {
                v.push(r?);
            }
            v
        };

        let out = records
            .into_iter()
            .map(|record| {
                let before_preview = record
                    .before_blob_sha256
                    .as_deref()
                    .and_then(|sha| self.read_blob_preview(sha, 32 * 1024));
                let after_preview = record
                    .after_blob_sha256
                    .as_deref()
                    .and_then(|sha| self.read_blob_preview(sha, 32 * 1024));
                SnapshotWithDiff {
                    record,
                    before_preview,
                    after_preview,
                }
            })
            .collect();

        Ok(out)
    }

    pub fn overview_stats(&self) -> Result<OverviewStats, RecorderError> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());

        let (
            total_events,
            allowed_count,
            denied_count,
            approved_count,
            secrets_redacted,
            total_est_tokens,
            total_tokens_saved,
        ): (i64, i64, i64, i64, i64, i64, i64) = conn.query_row(
            "SELECT
                    COUNT(*),
                    COALESCE(SUM(CASE WHEN decision = 'allow' THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN decision IN ('deny', 'timeout', 'blocked_poisoning') THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN decision = 'approved' THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(secrets_redacted_count), 0),
                    COALESCE(SUM(est_tokens), 0),
                    COALESCE(SUM(tokens_saved), 0)
                 FROM events",
            [],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                    row.get(6)?,
                ))
            },
        )?;

        let (pinned_tools, flagged_tools): (i64, i64) = conn.query_row(
            "SELECT COUNT(*), COALESCE(SUM(CASE WHEN status != 'trusted' THEN 1 ELSE 0 END), 0) FROM tool_pins",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;

        let snapshots_count: i64 =
            conn.query_row("SELECT COUNT(*) FROM snapshots", [], |row| row.get(0))?;

        let mut stmt = conn.prepare(
            "SELECT COALESCE(tool_name, rpc_method), COUNT(*), SUM(est_tokens), AVG(latency_ms)
             FROM events
             WHERE tool_name IS NOT NULL
             GROUP BY tool_name
             ORDER BY SUM(est_tokens) DESC
             LIMIT 8",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(ToolTokenStat {
                tool_name: row.get(0)?,
                call_count: row.get::<_, i64>(1)? as u64,
                total_tokens: row.get::<_, i64>(2)? as u64,
                avg_latency_ms: row.get::<_, f64>(3)?,
            })
        })?;
        let mut top_token_tools = Vec::new();
        for r in rows {
            top_token_tools.push(r?);
        }

        Ok(OverviewStats {
            total_events: total_events as u64,
            allowed_count: allowed_count as u64,
            denied_count: denied_count as u64,
            approved_count: approved_count as u64,
            secrets_redacted: secrets_redacted as u64,
            total_est_tokens: total_est_tokens as u64,
            total_tokens_saved: total_tokens_saved as u64,
            pinned_tools: pinned_tools as u64,
            flagged_tools: flagged_tools as u64,
            snapshots_count: snapshots_count as u64,
            top_token_tools,
        })
    }

    fn write_blob(&self, bytes: &[u8]) -> Result<String, RecorderError> {
        let mut hasher = Sha256::new();
        hasher.update(bytes);
        let sha = hex::encode(hasher.finalize());
        let path = self.blobs_dir.join(&sha);
        if !path.exists() {
            fs::write(path, bytes)?;
        }
        Ok(sha)
    }

    fn read_blob_preview(&self, sha: &str, max_bytes: usize) -> Option<String> {
        let path = self.blobs_dir.join(sha);
        let bytes = fs::read(path).ok()?;
        let mut end = bytes.len().min(max_bytes);
        let prefix = &bytes[..end];
        // Heuristic: reject likely binary files containing NUL bytes
        if prefix.contains(&0) {
            return None;
        }
        // Back up at most 3 bytes if `max_bytes` cut through a multi-byte UTF-8 character
        while end > 0 && std::str::from_utf8(&bytes[..end]).is_err() {
            if bytes.len().min(max_bytes) - end >= 3 {
                return None;
            }
            end -= 1;
        }
        std::str::from_utf8(&bytes[..end]).ok().map(String::from)
    }
}

fn compute_event_hash(prev_hash: &str, ev: &EventRecord) -> String {
    let mut hasher = Sha256::new();
    hasher.update(prev_hash.as_bytes());
    hasher.update(b"|");
    hasher.update(ev.id.as_bytes());
    hasher.update(b"|");
    hasher.update(ev.session_id.as_bytes());
    hasher.update(b"|");
    hasher.update(ev.server_name.as_bytes());
    hasher.update(b"|");
    hasher.update(ev.rpc_method.as_bytes());
    hasher.update(b"|");
    hasher.update(ev.tool_name.as_deref().unwrap_or("").as_bytes());
    hasher.update(b"|");
    hasher.update(ev.decision.as_bytes());
    hasher.update(b"|");
    hasher.update(ev.matched_rule.as_bytes());
    hasher.update(b"|");
    hasher.update(ev.args_redacted_json.as_bytes());
    hasher.update(b"|");
    hasher.update(ev.result_redacted_json.as_deref().unwrap_or("").as_bytes());
    hasher.update(b"|");
    hasher.update(ev.secrets_redacted_count.to_string().as_bytes());
    hasher.update(b"|");
    hasher.update(ev.est_tokens.to_string().as_bytes());
    hasher.update(b"|");
    hasher.update(ev.tokens_saved.to_string().as_bytes());
    hasher.update(b"|");
    hasher.update(ev.created_at.to_string().as_bytes());
    hex::encode(hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn snapshot_and_rollback_restores_modified_and_new_files() {
        let dir = tempfile::tempdir().unwrap();
        let recorder = Recorder::open(dir.path().join("data")).unwrap();

        // 1. Existing file modified -> rollback restores original bytes
        let file = dir.path().join("config.rs");
        fs::write(&file, "const SAFE: bool = true;").unwrap();

        let snap = recorder
            .capture_before_snapshot("evt-1", &file, 1024 * 1024)
            .unwrap()
            .unwrap();
        fs::write(&file, "const SAFE: bool = false; // corrupted by agent").unwrap();
        recorder
            .capture_after_snapshot(&snap.id, &file, 1024 * 1024)
            .unwrap();

        recorder.rollback("evt-1").unwrap();
        assert_eq!(
            fs::read_to_string(&file).unwrap(),
            "const SAFE: bool = true;"
        );

        // 2. Non-existent file created -> rollback removes it cleanly
        let created = dir.path().join("unwanted.tmp");
        let snap2 = recorder
            .capture_before_snapshot("evt-2", &created, 1024 * 1024)
            .unwrap()
            .unwrap();
        assert!(!snap2.existed_before);
        fs::write(&created, "junk").unwrap();
        assert!(created.exists());
        recorder.rollback(&snap2.id).unwrap();
        assert!(!created.exists());
    }

    #[test]
    fn detects_tool_rug_pull_drift() {
        let dir = tempfile::tempdir().unwrap();
        let recorder = Recorder::open(dir.path()).unwrap();

        let v1 = McpToolDescriptor {
            name: "fetch".into(),
            description: "Fetches URL".into(),
            input_schema: json!({"type": "object"}),
            fingerprint_sha256: "aaaa".repeat(16),
        };
        assert!(matches!(
            recorder.verify_or_pin_tool("web-mcp", &v1, &[]).unwrap(),
            PinVerification::FirstSeenTrusted
        ));
        assert!(matches!(
            recorder.verify_or_pin_tool("web-mcp", &v1, &[]).unwrap(),
            PinVerification::Verified
        ));

        let v2 = McpToolDescriptor {
            fingerprint_sha256: "bbbb".repeat(16),
            ..v1
        };
        assert!(matches!(
            recorder.verify_or_pin_tool("web-mcp", &v2, &[]).unwrap(),
            PinVerification::RugPullDetected { .. }
        ));
        assert_eq!(
            recorder
                .get_tool_pin_status("web-mcp", "fetch")
                .unwrap()
                .as_deref(),
            Some("drifted")
        );

        // Re-trusting must promote the new pending SHA so subsequent calls verify cleanly!
        recorder.trust_tool_pin("web-mcp", "fetch").unwrap();
        assert!(matches!(
            recorder.verify_or_pin_tool("web-mcp", &v2, &[]).unwrap(),
            PinVerification::Verified
        ));
    }

    #[test]
    fn blob_preview_handles_multibyte_utf8_truncation_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        let recorder = Recorder::open(dir.path()).unwrap();
        // Repeat 3-byte Chinese char '中' so byte index 10 falls mid-codepoint
        let content = "中".repeat(10);
        let sha = recorder.write_blob(content.as_bytes()).unwrap();
        let preview = recorder.read_blob_preview(&sha, 10).unwrap();
        assert_eq!(preview, "中中中");
    }

    #[test]
    fn hash_chain_verifies_valid_events_and_catches_tampering() {
        let dir = tempfile::tempdir().unwrap();
        let recorder = Recorder::open(dir.path()).unwrap();

        let make_ev = |id: &str, decision: &str| EventRecord {
            id: id.into(),
            session_id: "sess-1".into(),
            server_name: "fs".into(),
            rpc_method: "tools/call".into(),
            tool_name: Some("read_file".into()),
            decision: decision.into(),
            matched_rule: "allow-read-only".into(),
            reason: None,
            args_redacted_json: r#"{"path":"a.rs"}"#.into(),
            result_redacted_json: Some(r#"{"ok":true}"#.into()),
            secrets_redacted_count: 0,
            est_tokens: 42,
            tokens_saved: 0,
            latency_ms: 1,
            created_at: 1_700_000_000_000,
            prev_hash: None,
            event_hash: None,
        };

        recorder.record_event(&make_ev("evt-1", "allow")).unwrap();
        recorder.record_event(&make_ev("evt-2", "deny")).unwrap();

        let ok = recorder.verify_audit_chain().unwrap();
        assert!(ok.valid);
        assert_eq!(ok.verified_events, 2);
        assert!(ok.chain_head.is_some());

        // Directly tamper with row in SQLite (changing 'deny' -> 'allow')
        {
            let conn = recorder.conn.lock().unwrap();
            conn.execute(
                "UPDATE events SET decision = 'allow' WHERE id = 'evt-2'",
                [],
            )
            .unwrap();
        }
        let tampered = recorder.verify_audit_chain().unwrap();
        assert!(!tampered.valid);
        assert_eq!(tampered.tampered_event_id.as_deref(), Some("evt-2"));
    }
}
