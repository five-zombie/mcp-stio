//! Tool registry (T-1.1), admission + queue (T-1.2–T-1.4), dispatcher tiket
//! (T-1.5), plan hidup (T-1.9/D23), anti-livelock (T-1.10/D24), metrics (T-1.7).

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use rusqlite::params;
use serde_json::{Value, json};

use mcp_studio_core::policy::ToolPolicy;
use mcp_studio_core::queue::{Job, Queue, QueueConfig, ToolFailure};
use mcp_studio_core::tickets as domain;
use mcp_studio_storage::tickets as repo;
#[cfg(test)]
use mcp_studio_storage::tickets::DEFAULT_WORKSPACE;
use mcp_studio_storage::tickets::TicketError;

/// Registry: tool yang terekspos lewat `tools/list` (Fase 1 = domain tiket).
pub const TOOLS: &[ToolDef] = &[
    ToolDef {
        name: "ticket.create",
        description: "Buat tiket baru dengan scope dan kontrak rencana.",
    },
    ToolDef {
        name: "ticket.claim",
        description: "Klaim atomik tiket oleh agen.",
    },
    ToolDef {
        name: "ticket.release",
        description: "Lepaskan klaim tiket dengan alasan.",
    },
    ToolDef {
        name: "ticket.update",
        description: "Transisi state tiket (validasi tabel transisi; commit = review, wajib base_versions).",
    },
    ToolDef {
        name: "ticket.list",
        description: "Daftar tiket sesuai filter state.",
    },
    ToolDef {
        name: "ticket.history",
        description: "Riwayat transisi tiket dari audit.",
    },
    ToolDef {
        name: "ticket.contract",
        description: "Set/ubah kontrak simbol (menaikkan plan_version, memicu propagasi).",
    },
    ToolDef {
        name: "ticket.propose_contract_change",
        description: "Usulan revisi kontrak publik (dibatasi budget, D24).",
    },
    ToolDef {
        name: "ticket.ref",
        description: "Tandai pemakaian simbol dari tiket lain.",
    },
    ToolDef {
        name: "ticket.read",
        description: "Baca plan tiket lain + catat read-edge + ack notice.",
    },
    ToolDef {
        name: "ticket.check",
        description: "Cek notice pending + kestalenan referensi sebelum commit.",
    },
    ToolDef {
        name: "ticket.notices",
        description: "Daftar notice pending untuk agen.",
    },
    ToolDef {
        name: "ticket.freeze",
        description: "Planner membekukan plan tiket (teraudit).",
    },
    ToolDef {
        name: "escalate_to_architect",
        description: "Eskalasi konflik kontrak ke planner/tiket induk.",
    },
    ToolDef {
        name: "job.start",
        description: "Jalankan perintah/verifikasi lama di background; kembalikan job_id cepat + completion notice saat selesai (A9).",
    },
    ToolDef {
        name: "job.status",
        description: "Cek status, heartbeat, exit_code, dan potongan output terbaru background job.",
    },
    ToolDef {
        name: "job.wait",
        description: "Tunggu background job selesai dengan batas max_wait_ms (mengembalikan heartbeat bila masih berjalan).",
    },
    ToolDef {
        name: "job.cancel",
        description: "Batalkan background job aktif secara aman (kill + wait tanpa proses zombie).",
    },
    ToolDef {
        name: "job.list",
        description: "Daftar background job dalam workspace aktif (opsional filter status).",
    },
];

pub struct ToolDef {
    pub name: &'static str,
    pub description: &'static str,
}

/// Wrapper async untuk axum handler (default workspace).
#[cfg(test)]
pub async fn call_agent(
    rt: &Arc<ToolRuntime>,
    agent_id: &str,
    params: &Value,
) -> Result<Value, ToolFailure> {
    rt.call(agent_id, params).await
}

/// Wrapper async untuk axum handler dengan isolasi workspace (F3b).
pub async fn call_agent_in_workspace(
    rt: &Arc<ToolRuntime>,
    workspace_id: &str,
    agent_id: &str,
    params: &Value,
) -> Result<Value, ToolFailure> {
    rt.call_in_workspace(workspace_id, agent_id, params).await
}

/// `tools/list` difilter sesuai scope token (F3c) dan policy tool workspace (F3b):
/// tool di luar scope atau policy tidak pernah terlihat (mcp-protocol.md §8).
pub fn tools_list_json_filtered(rt: &ToolRuntime, workspace_id: &str, scopes: &[String]) -> Value {
    json!({
        "tools": TOOLS.iter()
            .filter(|t| {
                rt.is_tool_allowed(workspace_id, t.name)
                    && mcp_studio_storage::auth::has_scope(
                        scopes,
                        crate::auth::required_scope(t.name),
                    )
            })
            .map(tool_json)
            .collect::<Vec<_>>()
    })
}

fn tool_json(t: &ToolDef) -> Value {
    json!({
        "name": t.name,
        "description": t.description,
        "inputSchema": { "type": "object" }
    })
}

/// Telemetri dasar (T-1.7).
#[derive(Default)]
pub struct Metrics {
    pub tools_total: AtomicU64,
    pub tools_succeeded: AtomicU64,
    pub tools_failed: AtomicU64,
    /// Kegagalan persistensi status `tool_calls` — NFR-4 mewajibkan setiap
    /// request berakhir pada status eksplisit; lonjakan counter ini = alarm.
    pub persist_errors: AtomicU64,
}

impl Metrics {
    pub fn snapshot(&self, queue_depth: usize) -> Value {
        json!({
            "tools_total": self.tools_total.load(Ordering::Relaxed),
            "tools_succeeded": self.tools_succeeded.load(Ordering::Relaxed),
            "tools_failed": self.tools_failed.load(Ordering::Relaxed),
            "persist_errors": self.persist_errors.load(Ordering::Relaxed),
            "queue_depth": queue_depth,
        })
    }
}

/// Metrik per-tool untuk agregasi observability (T-4.10).
#[derive(Debug, Default, Clone)]
pub struct ToolStat {
    pub calls: u64,
    pub succeeded: u64,
    pub failed: u64,
    pub total_latency_ms: u64,
    pub max_latency_ms: u64,
}

/// Metrik terisolasi per workspace (T-3.9, T-4.10).
#[derive(Debug, Default, Clone)]
pub struct WorkspaceMetrics {
    pub tools_total: u64,
    pub tools_succeeded: u64,
    pub tools_failed: u64,
    pub timed_out: u64,
    pub expired: u64,
    pub cancelled: u64,
    pub policy_denied: u64,
    pub total_latency_ms: u64,
    pub max_latency_ms: u64,
    pub by_tool: HashMap<String, ToolStat>,
}

/// Konteks eksekusi tool (dibagikan ke worker queue).
pub struct ToolRuntime {
    pub db: Mutex<mcp_studio_storage::db::Db>,
    pub metrics: Metrics,
    /// Metrik per-workspace agar workspace A dan B terisolasi (T-3.9).
    pub ws_metrics: Mutex<HashMap<String, WorkspaceMetrics>>,
    /// Allowlist/denylist tool per-workspace sebelum queue (T-3.8).
    pub tool_policies: Mutex<HashMap<String, ToolPolicy>>,
    /// Direktori proyek yang diizinkan untuk mutasi (T-3.8; deny by default).
    pub trusted_dir_projects: Vec<PathBuf>,
    pub max_contract_mutations: u32,
    pub lease_ms: i64,
    pub timeout_ms: i64,
    pub ping_pong_window_ms: i64,
    pub ping_pong_threshold: u32,
    /// Pepper untuk hashing token workspace (F3c). Default dev; di produksi
    /// diturunkan dari master key.
    pub token_pepper: Vec<u8>,
    /// Master key AEAD untuk tabel `secrets` (F3a/F3d/F5/F6).
    pub master_key: mcp_studio_storage::secrets::MasterKey,
    /// Manager background job dengan heartbeat & completion notice (A9).
    pub jobs: Arc<mcp_studio_core::jobs::BackgroundJobs>,
    pub queue: OnceLock<Arc<Queue>>,
}

#[cfg(test)]
pub const DEV_PEPPER: &[u8] = b"mcp-studio-dev-pepper";

impl ToolRuntime {
    #[cfg(test)]
    pub fn new(db: mcp_studio_storage::db::Db, timeout_ms: i64) -> Arc<ToolRuntime> {
        Self::new_with_pepper(db, timeout_ms, DEV_PEPPER.to_vec())
    }

    #[cfg(test)]
    pub fn new_with_pepper(
        db: mcp_studio_storage::db::Db,
        timeout_ms: i64,
        token_pepper: Vec<u8>,
    ) -> Arc<ToolRuntime> {
        Self::new_with_options(
            db,
            timeout_ms,
            token_pepper,
            mcp_studio_storage::secrets::MasterKey::ephemeral([0x5Au8; 32], 1),
            Vec::new(),
        )
    }

    pub fn new_with_options(
        db: mcp_studio_storage::db::Db,
        timeout_ms: i64,
        token_pepper: Vec<u8>,
        master_key: mcp_studio_storage::secrets::MasterKey,
        trusted_dir_projects: Vec<PathBuf>,
    ) -> Arc<ToolRuntime> {
        Arc::new(ToolRuntime {
            db: Mutex::new(db),
            metrics: Metrics::default(),
            ws_metrics: Mutex::new(HashMap::new()),
            tool_policies: Mutex::new(HashMap::new()),
            trusted_dir_projects,
            max_contract_mutations: 2,
            lease_ms: 30 * 60 * 1000,
            timeout_ms,
            ping_pong_window_ms: 180_000,
            ping_pong_threshold: 3,
            token_pepper,
            master_key,
            jobs: mcp_studio_core::jobs::BackgroundJobs::new(),
            queue: OnceLock::new(),
        })
    }

    #[cfg(test)]
    pub fn set_tool_policy(&self, workspace_id: &str, policy: ToolPolicy) {
        let mut guard = mcp_studio_core::lock(&self.tool_policies);
        guard.insert(workspace_id.to_string(), policy);
    }

    pub fn is_tool_allowed(&self, workspace_id: &str, tool: &str) -> bool {
        let guard = mcp_studio_core::lock(&self.tool_policies);
        guard.get(workspace_id).is_none_or(|p| p.is_allowed(tool))
    }

    pub fn metrics_for(&self, workspace_id: &str) -> WorkspaceMetrics {
        let guard = mcp_studio_core::lock(&self.ws_metrics);
        guard.get(workspace_id).cloned().unwrap_or_default()
    }

    fn record_ws_metric(&self, workspace_id: &str, f: impl FnOnce(&mut WorkspaceMetrics)) {
        let mut guard = mcp_studio_core::lock(&self.ws_metrics);
        f(guard.entry(workspace_id.to_string()).or_default());
    }

    pub fn start_queue(self: &Arc<Self>) {
        let rt = self.clone();
        let executor: mcp_studio_core::queue::Executor = Arc::new(move |job: Job| {
            let rt = rt.clone();
            Box::pin(async move { rt.execute_sync(job).await })
        });
        let q = Queue::start(QueueConfig::default(), executor);
        // Hanya dipanggil sekali di startup; set gagal = bug wiring, bukan
        // kondisi runtime — queue kosong akan terlihat jelas di tools/call.
        let _ = self.queue.set(q);
    }
}

impl ToolRuntime {
    /// Depth queue untuk telemetri.
    pub fn queue_depth(&self) -> usize {
        self.queue.get().map(|q| q.depth()).unwrap_or(0)
    }

    /// Eksekusi job di worker: persist status (queued→running→final) di
    /// `tool_calls`, jalankan handler, kembalikan hasil.
    async fn execute_sync(&self, job: Job) -> Result<Value, ToolFailure> {
        let now = now_ms();
        {
            let conn = mcp_studio_core::lock(&self.db);
            repo::mark_tool_call(conn.conn(), &job.call_id, "running", None, now)
                .map_err(|e| ToolFailure::new("db_error", e.to_string()))?;
        }

        let result = if job.tool == "job.wait" {
            self.handle_job_wait(&job.workspace_id, &job.args).await
        } else {
            self.dispatch_args(
                &job.workspace_id,
                &job.tool,
                &job.agent_id,
                &job.args,
                &job.call_id,
            )
        };

        let now2 = now_ms();
        let latency_ms = now2.saturating_sub(now).max(0) as u64;
        match &result {
            Ok(_) => {
                self.metrics.tools_succeeded.fetch_add(1, Ordering::Relaxed);
                self.record_ws_metric(&job.workspace_id, |m| {
                    m.tools_succeeded += 1;
                    m.total_latency_ms = m.total_latency_ms.saturating_add(latency_ms);
                    m.max_latency_ms = m.max_latency_ms.max(latency_ms);
                    let entry = m.by_tool.entry(job.tool.clone()).or_default();
                    entry.calls += 1;
                    entry.succeeded += 1;
                    entry.total_latency_ms = entry.total_latency_ms.saturating_add(latency_ms);
                    entry.max_latency_ms = entry.max_latency_ms.max(latency_ms);
                });
                let conn = mcp_studio_core::lock(&self.db);
                // Hasil tool sudah dieksekusi — kegagalan pencatatan riwayat
                // tidak boleh mengubah jawaban agen, tetapi WAJIB terlihat:
                // dihitung sebagai persist_errors (NFR-4 alarm), bukan ditelan.
                if repo::mark_tool_call(conn.conn(), &job.call_id, "succeeded", None, now2).is_err()
                {
                    self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                }
            }
            Err(f) => {
                self.metrics.tools_failed.fetch_add(1, Ordering::Relaxed);
                self.record_ws_metric(&job.workspace_id, |m| {
                    m.tools_failed += 1;
                    match f.code.as_str() {
                        "timed_out" => m.timed_out += 1,
                        "expired" => m.expired += 1,
                        "cancelled" => m.cancelled += 1,
                        _ => {}
                    }
                    m.total_latency_ms = m.total_latency_ms.saturating_add(latency_ms);
                    m.max_latency_ms = m.max_latency_ms.max(latency_ms);
                    let entry = m.by_tool.entry(job.tool.clone()).or_default();
                    entry.calls += 1;
                    entry.failed += 1;
                    entry.total_latency_ms = entry.total_latency_ms.saturating_add(latency_ms);
                    entry.max_latency_ms = entry.max_latency_ms.max(latency_ms);
                });
                let state: &str = if f.code == "timed_out" || f.code == "expired" {
                    &f.code
                } else {
                    "failed"
                };
                let conn = mcp_studio_core::lock(&self.db);
                if repo::mark_tool_call(conn.conn(), &job.call_id, state, Some(&f.code), now2)
                    .is_err()
                {
                    self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        result
    }

    /// Entry point tools/call dari MCP pada default workspace.
    #[cfg(test)]
    pub async fn call(&self, agent_id: &str, args: &Value) -> Result<Value, ToolFailure> {
        self.call_in_workspace(DEFAULT_WORKSPACE, agent_id, args)
            .await
    }

    /// Entry point tools/call terisolasi per workspace (T-1.4, T-3.8, T-3.9).
    pub async fn call_in_workspace(
        &self,
        workspace_id: &str,
        agent_id: &str,
        args: &Value,
    ) -> Result<Value, ToolFailure> {
        self.metrics.tools_total.fetch_add(1, Ordering::Relaxed);
        self.record_ws_metric(workspace_id, |m| m.tools_total += 1);

        let tool = args
            .get("name")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ToolFailure::new("invalid_params", "field name wajib ada"))?
            .to_string();

        // Allowlist/denylist tool diperiksa SEBELUM masuk queue (T-3.8).
        if !self.is_tool_allowed(workspace_id, &tool) {
            self.metrics.tools_failed.fetch_add(1, Ordering::Relaxed);
            self.record_ws_metric(workspace_id, |m| {
                m.tools_failed += 1;
                m.policy_denied += 1;
            });
            return Err(ToolFailure::new(
                "tool_denied",
                format!("tool '{tool}' tidak diizinkan oleh kebijakan workspace"),
            ));
        }

        let tool_args = args.get("arguments").cloned().unwrap_or(json!({}));
        let idempotency_key = tool_args
            .get("idempotency_key")
            .and_then(|v| v.as_str())
            .map(String::from);
        let ticket_id = tool_args
            .get("ticket_id")
            .and_then(|v| v.as_str())
            .map(String::from);

        let now = now_ms();
        let call_id = format!("c_{}", short_id());

        // Idempotency (T-1.4): terisolasi per workspace_id.
        if let Some(key) = &idempotency_key {
            let existing = {
                let conn = mcp_studio_core::lock(&self.db);
                repo::find_by_idempotency(conn.conn(), workspace_id, key)
                    .map_err(|e| ToolFailure::new("db_error", e.to_string()))?
            };
            if let Some(prev) = existing {
                return Ok(json!({
                    "replay": true,
                    "call_id": prev.id,
                    "state": prev.state,
                    "tool": prev.tool_name,
                }));
            }
        }

        // Persist + admission.
        let call_row = repo::ToolCall {
            id: call_id.clone(),
            workspace_id: workspace_id.into(),
            ticket_id: ticket_id.clone(),
            agent_id: Some(agent_id.to_string()),
            tool_name: tool.clone(),
            state: "queued".into(),
            idempotency_key,
            deadline_at: Some(now + self.timeout_ms),
            created_at: now,
            started_at: None,
            finished_at: None,
            error_code: None,
        };
        {
            let conn = mcp_studio_core::lock(&self.db);
            repo::insert_tool_call(conn.conn(), &call_row).map_err(|e| match e {
                TicketError::Duplicate(_) => ToolFailure::new(
                    "idempotency_conflict",
                    "idempotency_key sudah dipakai call lain yang masih berjalan",
                ),
                other => ToolFailure::new("db_error", other.to_string()),
            })?;
        }

        let job = Job {
            call_id,
            workspace_id: workspace_id.into(),
            tool,
            agent_id: agent_id.to_string(),
            ticket_id,
            args: tool_args,
            deadline_at: now + self.timeout_ms,
        };
        let queue = self
            .queue
            .get()
            .ok_or_else(|| ToolFailure::new("queue_unavailable", "queue belum start"))?;
        let rx = queue
            .submit(job)
            .map_err(|e| ToolFailure::new(e.code(), "backpressure: antrean penuh"))?;
        rx.await
            .unwrap_or_else(|_| Err(ToolFailure::new("cancelled", "worker hilang")))
    }

    /// Router argumen → handler tiket (sync; SQLite ops cepat, terisolasi per workspace).
    fn dispatch_args(
        &self,
        workspace_id: &str,
        tool: &str,
        agent_id: &str,
        args: &Value,
        _call_id: &str,
    ) -> Result<Value, ToolFailure> {
        let conn = mcp_studio_core::lock(&self.db);
        let conn = conn.conn();
        let now = now_ms();
        let arg = |k: &str| args.get(k).and_then(|v| v.as_str()).map(String::from);

        match tool {
            "ticket.create" => {
                let title = arg("title")
                    .ok_or_else(|| ToolFailure::new("invalid_params", "title wajib"))?;
                let desc = arg("description").unwrap_or_default();
                let scope = args.get("scope").cloned().unwrap_or(json!([])).to_string();
                let expires = args.get("expires_at_ms").and_then(|v| v.as_i64());
                let t =
                    repo::create_ticket(conn, workspace_id, &title, &desc, &scope, expires, now)
                        .map_err(fail)?;
                Ok(json!({ "ticket_id": t.id, "state": t.state, "plan_version": t.plan_version }))
            }
            "ticket.claim" => {
                let tid = arg("ticket_id")
                    .ok_or_else(|| ToolFailure::new("invalid_params", "ticket_id wajib"))?;
                match repo::try_claim(conn, workspace_id, &tid, agent_id, now, self.lease_ms)
                    .map_err(fail)?
                {
                    Some(t) => {
                        Ok(json!({ "ticket_id": t.id, "state": t.state, "owner": t.owner_agent }))
                    }
                    None => Err(ToolFailure::new(
                        "claim_conflict",
                        "tiket sudah diklaim agen lain",
                    )),
                }
            }
            "ticket.release" => {
                let tid = arg("ticket_id")
                    .ok_or_else(|| ToolFailure::new("invalid_params", "ticket_id wajib"))?;
                let reason = arg("reason").unwrap_or_default();
                let t = repo::transition(
                    conn,
                    workspace_id,
                    &tid,
                    domain::TicketState::Open,
                    domain::Actor::Agent,
                    Some(agent_id),
                    &reason,
                    now,
                )
                .map_err(fail)?;
                Ok(json!({ "ticket_id": t.id, "state": t.state }))
            }
            "ticket.update" => {
                let tid = arg("ticket_id")
                    .ok_or_else(|| ToolFailure::new("invalid_params", "ticket_id wajib"))?;
                let to = arg("state")
                    .ok_or_else(|| ToolFailure::new("invalid_params", "state wajib"))?;
                let state = domain::TicketState::parse(&to)
                    .ok_or_else(|| ToolFailure::new("invalid_params", "state tidak dikenal"))?;
                let reason = arg("reason").unwrap_or_default();

                // Commit (→ review) wajib base_versions (D24 optimistic locking).
                if state == domain::TicketState::Review {
                    let stale =
                        repo::commit_stale_check(conn, workspace_id, &tid, &[]).map_err(fail)?;
                    // base_versions eksplisit divalidasi di bawah bila disertakan.
                    let bases: Vec<(String, i64)> = args
                        .get("base_versions")
                        .and_then(|v| v.as_object())
                        .map(|m| {
                            m.iter()
                                .filter_map(|(k, v)| v.as_i64().map(|n| (k.clone(), n)))
                                .collect()
                        })
                        .unwrap_or_default();
                    let stale = if bases.is_empty() && !args.get("base_versions").is_some() {
                        stale // tanpa base_versions → pakai baseline refs
                    } else {
                        repo::commit_stale_check(conn, workspace_id, &tid, &bases).map_err(fail)?
                    };
                    if !stale.is_empty() {
                        return Err(ToolFailure::new(
                            "stale_reference",
                            serde_json::to_string(&json!({
                                "message": "reference stale: baca ulang plan versi terbaru sebelum commit",
                                "stale": stale,
                            }))
                            .unwrap_or_default(),
                        ));
                    }
                }

                let t = repo::transition(
                    conn,
                    workspace_id,
                    &tid,
                    state,
                    domain::Actor::Agent,
                    Some(agent_id),
                    &reason,
                    now,
                )
                .map_err(fail)?;
                Ok(json!({ "ticket_id": t.id, "state": t.state }))
            }
            "ticket.list" => {
                let state = arg("state");
                let list =
                    repo::list_tickets(conn, workspace_id, state.as_deref()).map_err(fail)?;
                Ok(json!(
                    list.iter()
                        .map(|t| json!({
                            "id": t.id, "title": t.title, "state": t.state,
                            "owner": t.owner_agent, "plan_version": t.plan_version,
                            "frozen": t.plan_frozen,
                        }))
                        .collect::<Vec<_>>()
                ))
            }
            "ticket.history" => {
                let tid = arg("ticket_id")
                    .ok_or_else(|| ToolFailure::new("invalid_params", "ticket_id wajib"))?;
                let mut stmt = conn
                    .prepare(
                        "SELECT actor_id, action, metadata_json, created_at FROM audit_log
                         WHERE workspace_id = ?1 AND target_id = ?2 AND action LIKE 'ticket.%'
                         ORDER BY created_at DESC LIMIT 100",
                    )
                    .map_err(|e| ToolFailure::new("db_error", e.to_string()))?;
                let rows = stmt
                    .query_map(params![workspace_id, tid], |r| {
                        Ok(json!({
                            "actor": r.get::<_, Option<String>>(0)?,
                            "action": r.get::<_, String>(1)?,
                            "meta": r.get::<_, String>(2)?,
                            "at": r.get::<_, i64>(3)?,
                        }))
                    })
                    .map_err(|e| ToolFailure::new("db_error", e.to_string()))?;
                let items: Vec<Value> = rows
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|e| ToolFailure::new("db_error", e.to_string()))?;
                Ok(json!({ "history": items }))
            }
            "ticket.contract" | "ticket.propose_contract_change" => {
                let tid = arg("ticket_id")
                    .ok_or_else(|| ToolFailure::new("invalid_params", "ticket_id wajib"))?;
                let symbol = arg("symbol")
                    .ok_or_else(|| ToolFailure::new("invalid_params", "symbol wajib"))?;
                let kind = arg("kind").unwrap_or_else(|| "function".into());
                let signature = args
                    .get("signature")
                    .cloned()
                    .unwrap_or(json!({}))
                    .to_string();
                // `ticket.propose_contract_change` adalah jalur eksplisit (D24 #3):
                // selalu menaikkan versi. `ticket.contract` adalah jalur implicit:
                // bila `source` diberi, versi hanya naik ketika permukaan publik AST berubah.
                let explicit = tool == "ticket.propose_contract_change";
                let public_hash = match arg("source") {
                    Some(src) => {
                        match mcp_studio_ast_engine::public_contract_hash_detail(&src, &symbol)
                            .map_err(|e| ToolFailure::new("ast_error", e.to_string()))?
                        {
                            mcp_studio_ast_engine::ContractHash::Public(h) => Some(h),
                            mcp_studio_ast_engine::ContractHash::NonPublic => None,
                            mcp_studio_ast_engine::ContractHash::NotFound => {
                                return Err(ToolFailure::new(
                                    "symbol_not_found",
                                    format!(
                                        "simbol '{symbol}' tidak ditemukan di source \
                                         (kind didukung: function/struct/enum/trait/module)"
                                    ),
                                ));
                            }
                        }
                    }
                    None => None,
                };

                // Semantic AST gate (D24 #3): refactor internal → tanpa bump,
                // tanpa propagasi, tanpa memakan budget mutasi.
                if !explicit
                    && let Some(h) = &public_hash
                    && repo::contract_hash_unchanged(conn, workspace_id, &tid, &symbol, h)
                        .map_err(fail)?
                {
                    let existing = repo::get_contract(conn, workspace_id, &tid, &symbol)
                        .map_err(fail)?
                        .ok_or_else(|| ToolFailure::new("not_found", "kontrak hilang"))?;
                    return Ok(json!({
                        "contract_version": existing.version,
                        "version_bumped": false,
                        "plan_version_propagated": false,
                        "message": "public contract tidak berubah (refactor internal); versi dipertahankan",
                    }));
                }

                // Anti-livelock: budget + frozen (D24).
                repo::check_contract_budget(conn, workspace_id, &tid, self.max_contract_mutations)
                    .map_err(fail)?;

                // Upsert kontrak + propagasi (notice/`unfinished`) dalam satu
                // transaksi (F2c): kegagalan di antaranya tidak boleh menaikkan
                // versi tanpa notice.
                let write = repo::ContractWrite {
                    symbol: &symbol,
                    kind: &kind,
                    signature_json: &signature,
                    public_hash: public_hash.as_deref().unwrap_or(""),
                };
                let (contract, notified) =
                    repo::commit_contract_change(conn, workspace_id, &tid, &write, now)
                        .map_err(fail)?;

                // Ping-pong breaker (D24).
                let events = repo::recent_contract_mutations(
                    conn,
                    workspace_id,
                    self.ping_pong_window_ms,
                    now,
                )
                .map_err(fail)?;
                if let Some((a, b)) = domain::detect_ping_pong(
                    &events,
                    self.ping_pong_window_ms,
                    self.ping_pong_threshold,
                ) {
                    repo::freeze_ping_pong(conn, workspace_id, &a, &b, now).map_err(fail)?;
                    return Ok(json!({
                        "contract_version": contract.version,
                        "version_bumped": true,
                        "frozen": true,
                        "message": format!("ping-pong terdeteksi antara {a} dan {b}; keduanya dibekukan dan dieskalasi"),
                    }));
                }

                Ok(
                    json!({ "contract_version": contract.version, "version_bumped": true, "plan_version_propagated": true, "notified": notified }),
                )
            }
            "ticket.ref" => {
                let tid = arg("ticket_id")
                    .ok_or_else(|| ToolFailure::new("invalid_params", "ticket_id wajib"))?;
                let rt = arg("ref_ticket_id")
                    .ok_or_else(|| ToolFailure::new("invalid_params", "ref_ticket_id wajib"))?;
                let symbol = arg("symbol")
                    .ok_or_else(|| ToolFailure::new("invalid_params", "symbol wajib"))?;
                let note = arg("note").unwrap_or_default();
                repo::add_ref(conn, workspace_id, &tid, &rt, &symbol, &note, now).map_err(fail)?;
                Ok(json!({ "ok": true }))
            }
            "ticket.read" => {
                let tid = arg("ticket_id")
                    .ok_or_else(|| ToolFailure::new("invalid_params", "ticket_id wajib"))?;
                // reader = tiket aktif milik agen (claimed/in_progress/unfinished pertama)
                let reader = repo::list_tickets(conn, workspace_id, None)
                    .map_err(fail)?
                    .into_iter()
                    .find(|t| {
                        t.owner_agent.as_deref() == Some(agent_id)
                            && domain::TicketState::parse(&t.state)
                                .map(|s| s.allows_work())
                                .unwrap_or(false)
                    })
                    .map(|t| t.id);
                let mut acked = 0;
                if let Some(reader_id) = &reader {
                    acked = repo::ack_by_reading(conn, workspace_id, reader_id, &tid, now)
                        .map_err(fail)?;
                } else {
                    repo::record_read(conn, workspace_id, &format!("agent:{agent_id}"), &tid, now)
                        .map_err(fail)?;
                }
                let plan = repo::get_ticket(conn, workspace_id, &tid)
                    .map_err(fail)?
                    .ok_or_else(|| ToolFailure::new("not_found", "tiket tidak ditemukan"))?;
                let contracts = repo::list_contracts(conn, workspace_id, &tid).map_err(fail)?;
                Ok(json!({
                    "ticket_id": plan.id,
                    "plan_version": plan.plan_version,
                    "description": plan.description,
                    "contracts": contracts.iter().map(|c| json!({
                        "symbol": c.symbol, "kind": c.kind,
                        "signature": serde_json::from_str::<Value>(&c.signature_json).unwrap_or(json!({})),
                        "version": c.version,
                    })).collect::<Vec<_>>(),
                    "acked_notices": acked,
                }))
            }
            "ticket.check" => {
                // notice pending milik agen + kestalenan referensi tiketnya
                let owned: Vec<String> = repo::list_tickets(conn, workspace_id, None)
                    .map_err(fail)?
                    .into_iter()
                    .filter(|t| t.owner_agent.as_deref() == Some(agent_id))
                    .map(|t| t.id)
                    .collect();
                let notices = repo::pending_notices(conn, workspace_id, &owned).map_err(fail)?;
                let mut stale = Vec::new();
                for t in &owned {
                    stale.extend(
                        repo::commit_stale_check(conn, workspace_id, t, &[]).map_err(fail)?,
                    );
                }
                Ok(
                    json!({ "notices": notices.iter().map(notice_json).collect::<Vec<_>>(), "stale": stale }),
                )
            }
            "ticket.notices" => {
                let owned: Vec<String> = repo::list_tickets(conn, workspace_id, None)
                    .map_err(fail)?
                    .into_iter()
                    .filter(|t| t.owner_agent.as_deref() == Some(agent_id))
                    .map(|t| t.id)
                    .collect();
                let notices = repo::pending_notices(conn, workspace_id, &owned).map_err(fail)?;
                Ok(json!({ "notices": notices.iter().map(notice_json).collect::<Vec<_>>() }))
            }
            "ticket.freeze" => {
                let tid = arg("ticket_id")
                    .ok_or_else(|| ToolFailure::new("invalid_params", "ticket_id wajib"))?;
                let reason = arg("reason").unwrap_or_else(|| "manual".into());
                let t = repo::get_ticket(conn, workspace_id, &tid)
                    .map_err(fail)?
                    .ok_or_else(|| ToolFailure::new("not_found", "tiket tidak ditemukan"))?;
                repo::audit(
                    conn,
                    "oauth",
                    Some(agent_id),
                    "ticket.freeze",
                    Some(workspace_id),
                    Some("ticket"),
                    Some(&t.id),
                    &json!({ "reason": reason }).to_string(),
                    now,
                )
                .map_err(|e| fail(TicketError::Db(e)))?;
                // freeze via SQL langsung (state machine tidak mengatur frozen)
                conn.execute(
                    "UPDATE tickets SET plan_frozen = 1, plan_frozen_reason = ?1, updated_at = ?2
                     WHERE workspace_id = ?3 AND id = ?4",
                    rusqlite::params![reason, now, workspace_id, t.id],
                )
                .map_err(|e| ToolFailure::new("db_error", e.to_string()))?;
                Ok(json!({ "ticket_id": t.id, "frozen": true }))
            }
            "escalate_to_architect" => {
                let tid = arg("ticket_id")
                    .ok_or_else(|| ToolFailure::new("invalid_params", "ticket_id wajib"))?;
                let summary = arg("summary").unwrap_or_else(|| "(tanpa ringkasan)".into());
                let id = repo::insert_notice_public(
                    conn,
                    workspace_id,
                    &tid,
                    &tid,
                    "",
                    "conflict_escalation",
                    &summary,
                    now,
                )
                .map_err(fail)?;
                Ok(json!({ "notice_id": id, "escalated": true }))
            }
            "job.start" => {
                let program = arg("program")
                    .ok_or_else(|| ToolFailure::new("invalid_params", "program wajib ada"))?;
                let cmd_args: Vec<String> = args
                    .get("args")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|v| v.as_str().map(String::from))
                            .collect()
                    })
                    .unwrap_or_default();
                let timeout_ms = args.get("timeout_ms").and_then(|v| v.as_i64());
                let label = arg("label");
                let cwd = mcp_studio_storage::workspaces::get(conn, workspace_id)
                    .ok()
                    .flatten()
                    .map(|w| w.project_dir)
                    .filter(|p| !p.trim().is_empty())
                    .map(PathBuf::from);
                if let Some(ref dir) = cwd
                    && !self.trusted_dir_projects.is_empty()
                {
                    mcp_studio_core::policy::validate_project_dir(dir, &self.trusted_dir_projects)
                        .map_err(|e| ToolFailure::new("untrusted_dir", e.to_string()))?;
                }
                let snap = self
                    .jobs
                    .start_command(mcp_studio_core::jobs::StartCommandReq {
                        workspace_id: workspace_id.to_string(),
                        agent_id: agent_id.to_string(),
                        program,
                        args: cmd_args,
                        cwd,
                        label,
                        timeout_ms,
                    })
                    .map_err(map_job_err)?;
                Ok(json!({
                    "job_id": snap.id,
                    "status": snap.status.as_str(),
                    "label": snap.label,
                    "timeout_ms": snap.timeout_ms,
                    "poll_after_ms": mcp_studio_core::jobs::HEARTBEAT_INTERVAL_MS,
                }))
            }
            "job.status" => {
                let jid = arg("job_id")
                    .ok_or_else(|| ToolFailure::new("invalid_params", "job_id wajib ada"))?;
                let snap = self.jobs.status(workspace_id, &jid).map_err(map_job_err)?;
                Ok(job_snapshot_json(&snap, false))
            }
            "job.cancel" => {
                let jid = arg("job_id")
                    .ok_or_else(|| ToolFailure::new("invalid_params", "job_id wajib ada"))?;
                let snap = self.jobs.cancel(workspace_id, &jid).map_err(map_job_err)?;
                Ok(job_snapshot_json(&snap, false))
            }
            "job.list" => {
                let status = arg("status");
                let list = self.jobs.list(workspace_id, status.as_deref());
                Ok(json!({
                    "jobs": list.iter().map(|s| job_snapshot_json(s, false)).collect::<Vec<_>>()
                }))
            }
            other => Err(ToolFailure::new(
                "tool_not_found",
                format!("tool '{other}' tidak terdaftar"),
            )),
        }
    }

    async fn handle_job_wait(
        &self,
        workspace_id: &str,
        args: &Value,
    ) -> Result<Value, ToolFailure> {
        let jid = args
            .get("job_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ToolFailure::new("invalid_params", "job_id wajib ada"))?;
        let max_wait_ms = args.get("max_wait_ms").and_then(|v| v.as_u64());
        let (snap, heartbeat) = self
            .jobs
            .wait(workspace_id, jid, max_wait_ms)
            .await
            .map_err(map_job_err)?;
        Ok(job_snapshot_json(&snap, heartbeat))
    }
}

fn map_job_err(e: mcp_studio_core::jobs::JobError) -> ToolFailure {
    use mcp_studio_core::jobs::JobError;
    match e {
        JobError::InvalidCommand(m) => ToolFailure::new("invalid_params", m),
        JobError::CapacityReached | JobError::WorkspaceLimitReached => {
            ToolFailure::new("queue_full", e.to_string())
        }
        JobError::NotFound => ToolFailure::new("not_found", e.to_string()),
    }
}

fn job_snapshot_json(s: &mcp_studio_core::jobs::JobSnapshot, heartbeat: bool) -> Value {
    json!({
        "job_id": s.id,
        "label": s.label,
        "status": s.status.as_str(),
        "heartbeat": heartbeat,
        "exit_code": s.exit_code,
        "elapsed_ms": s.elapsed_ms,
        "last_heartbeat_ms": s.last_heartbeat_ms,
        "timeout_ms": s.timeout_ms,
        "output_tail": s.output_tail,
        "output_truncated": s.output_truncated,
        "error": s.error,
        "poll_after_ms": if s.status.is_terminal() { Value::Null } else { json!(mcp_studio_core::jobs::HEARTBEAT_INTERVAL_MS) },
    })
}

/// Notice piggyback terisolasi per workspace (D23, T-3.9, A9 background jobs).
pub fn pending_notices_for_workspace(
    rt: &ToolRuntime,
    workspace_id: &str,
    agent_id: &str,
) -> Vec<Value> {
    let mut out: Vec<Value> = {
        let conn = mcp_studio_core::lock(&rt.db);
        let owned: Vec<String> = repo::list_tickets(conn.conn(), workspace_id, None)
            .unwrap_or_default()
            .into_iter()
            .filter(|t| t.owner_agent.as_deref() == Some(agent_id))
            .map(|t| t.id)
            .collect();
        repo::pending_notices(conn.conn(), workspace_id, &owned)
            .unwrap_or_default()
            .iter()
            .map(notice_json)
            .collect()
    };
    for jn in rt.jobs.take_notices(workspace_id, agent_id) {
        out.push(json!({
            "kind": "job.completed",
            "job_id": jn.job_id,
            "label": jn.label,
            "status": jn.status.as_str(),
            "exit_code": jn.exit_code,
            "elapsed_ms": jn.elapsed_ms,
            "message": jn.summary,
            "finished_at_ms": jn.finished_at_ms,
        }));
    }
    out
}

fn notice_json(n: &repo::Notice) -> Value {
    json!({
        "id": n.id,
        "ticket_id": n.ticket_id,
        "from_ticket": n.from_ticket,
        "symbol": n.symbol,
        "kind": n.kind,
        "message": n.message,
    })
}

fn fail(e: TicketError) -> ToolFailure {
    match e {
        TicketError::Frozen(msg) => ToolFailure::new("ERR_CONTRACT_FROZEN", msg),
        other => ToolFailure::new("ticket_error", other.to_string()),
    }
}

fn short_id() -> String {
    let mut b = [0u8; 8];
    use rand::RngCore;
    rand::rng().fill_bytes(&mut b);
    hex::encode(b)
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    const SRC_V1: &str = "pub fn add(a: i32, b: i32) -> i32 { a + b }";
    const SRC_INTERNAL_REFACTOR: &str = "pub fn add(x: i32, y: i32) -> i32 { x + y + 1 }";
    const SRC_SIGNATURE: &str = "pub fn add(a: i64, b: i64) -> i64 { a + b }";

    fn runtime() -> Arc<ToolRuntime> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("mcp-studio-tools-{}-{}", std::process::id(), nanos));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("t.db");
        let db = mcp_studio_storage::db::Db::open(&db_path).unwrap();
        mcp_studio_storage::db::migrate(&db, &db_path, &dir.join("backups"), 1_796_342_400_000)
            .unwrap();
        let rt = ToolRuntime::new(db, 30_000);
        rt.start_queue();
        rt
    }

    async fn call(rt: &Arc<ToolRuntime>, tool: &str, arguments: Value) -> Value {
        call_agent(
            rt,
            "agent-1",
            &json!({ "name": tool, "arguments": arguments }),
        )
        .await
        .expect("tool call")
    }

    async fn call_err(rt: &Arc<ToolRuntime>, tool: &str, arguments: Value) -> ToolFailure {
        call_agent(
            rt,
            "agent-1",
            &json!({ "name": tool, "arguments": arguments }),
        )
        .await
        .expect_err("tool call harus gagal")
    }

    async fn new_ticket(rt: &Arc<ToolRuntime>) -> String {
        let created = call(rt, "ticket.create", json!({ "title": "T", "scope": [] })).await;
        created["ticket_id"].as_str().unwrap().to_string()
    }

    #[tokio::test]
    async fn semantic_gate_menjaga_versi_saat_refactor_internal() {
        let rt = runtime();
        let tid = new_ticket(&rt).await;

        let r1 = call(
            &rt,
            "ticket.contract",
            json!({ "ticket_id": tid, "symbol": "add", "kind": "function", "source": SRC_V1 }),
        )
        .await;
        assert_eq!(r1["version_bumped"], json!(true));
        assert_eq!(r1["contract_version"], json!(1));

        // Refactor internal (params diganti nama, badan berubah) → tidak bump.
        let r2 = call(
            &rt,
            "ticket.contract",
            json!({ "ticket_id": tid, "symbol": "add", "kind": "function", "source": SRC_INTERNAL_REFACTOR }),
        )
        .await;
        assert_eq!(r2["version_bumped"], json!(false));
        assert_eq!(r2["contract_version"], json!(1));

        // Ubah tanda tangan publik → bump.
        let r3 = call(
            &rt,
            "ticket.contract",
            json!({ "ticket_id": tid, "symbol": "add", "kind": "function", "source": SRC_SIGNATURE }),
        )
        .await;
        assert_eq!(r3["version_bumped"], json!(true));
        assert_eq!(r3["contract_version"], json!(2));
    }

    #[tokio::test]
    async fn jalur_eksplisit_selalu_menaikkan_versi() {
        let rt = runtime();
        let tid = new_ticket(&rt).await;
        let _ = call(
            &rt,
            "ticket.contract",
            json!({ "ticket_id": tid, "symbol": "add", "source": SRC_V1 }),
        )
        .await;

        let r = call(
            &rt,
            "ticket.propose_contract_change",
            json!({ "ticket_id": tid, "symbol": "add", "source": SRC_INTERNAL_REFACTOR }),
        )
        .await;
        assert_eq!(r["version_bumped"], json!(true));
        assert_eq!(r["contract_version"], json!(2));
    }

    #[tokio::test]
    async fn contract_source_simbol_tidak_ditemukan_error_eksplisit() {
        let rt = runtime();
        let tid = new_ticket(&rt).await;
        let err = call_err(
            &rt,
            "ticket.contract",
            json!({ "ticket_id": tid, "symbol": "missing", "source": SRC_V1 }),
        )
        .await;
        assert_eq!(err.code, "symbol_not_found");
    }

    #[tokio::test]
    async fn isolasi_dua_workspace_tiket_idempotency_dan_metrik() {
        let rt = runtime();
        let (ws_a, ws_b) = {
            let db = mcp_studio_core::lock(&rt.db);
            let spec = |slug: &str| mcp_studio_storage::workspaces::NewWorkspace {
                slug: slug.into(),
                title: slug.into(),
                description: String::new(),
                project_dir: format!("/tmp/{slug}"),
                host: "127.0.0.1".into(),
                preferred_port: None,
                mcp_name: format!("mcp-{slug}"),
                mcp_version: "0.1.0".into(),
                mcp_instructions: String::new(),
                auth_mode: "none".into(),
                auto_start: false,
                symbol_source: "auto".into(),
                ignored_paths_json: "[]".into(),
            };
            let a =
                mcp_studio_storage::workspaces::create(db.conn(), &spec("ws-alpha"), 100).unwrap();
            let b =
                mcp_studio_storage::workspaces::create(db.conn(), &spec("ws-beta"), 101).unwrap();
            (a.id, b.id)
        };

        // Buat tiket di ws_a dengan idempotency_key "k1"
        let created_a = rt
            .call_in_workspace(
                &ws_a,
                "agent-1",
                &json!({
                    "name": "ticket.create",
                    "arguments": { "title": "Tugas Alpha", "idempotency_key": "k1" }
                }),
            )
            .await
            .unwrap();
        let tid_a = created_a["ticket_id"].as_str().unwrap().to_string();

        // Idempotency key yang sama ("k1") di ws_b TIDAK bentrok / tidak me-replay ws_a
        let created_b = rt
            .call_in_workspace(
                &ws_b,
                "agent-1",
                &json!({
                    "name": "ticket.create",
                    "arguments": { "title": "Tugas Beta", "idempotency_key": "k1" }
                }),
            )
            .await
            .unwrap();
        assert!(created_b.get("replay").is_none());
        let tid_b = created_b["ticket_id"].as_str().unwrap().to_string();
        assert_ne!(tid_a, tid_b);

        // ticket.list di ws_a hanya melihat tiket ws_a, bukan ws_b
        let list_a = rt
            .call_in_workspace(
                &ws_a,
                "agent-1",
                &json!({ "name": "ticket.list", "arguments": {} }),
            )
            .await
            .unwrap();
        assert_eq!(list_a.as_array().unwrap().len(), 1);
        assert_eq!(list_a[0]["id"], json!(tid_a));

        // Agen di ws_b tidak dapat mengklaim tiket milik ws_a
        let claim_cross = rt
            .call_in_workspace(
                &ws_b,
                "agent-2",
                &json!({ "name": "ticket.claim", "arguments": { "ticket_id": tid_a } }),
            )
            .await;
        assert!(claim_cross.is_err());

        // Metrik terisolasi per workspace
        let ma = rt.metrics_for(&ws_a);
        let mb = rt.metrics_for(&ws_b);
        assert_eq!(ma.tools_total, 2);
        assert_eq!(ma.tools_succeeded, 2);
        assert_eq!(mb.tools_total, 2);
        assert_eq!(mb.tools_succeeded, 1);
        assert_eq!(mb.tools_failed, 1);
    }

    #[tokio::test]
    async fn tool_policy_menolak_sebelum_queue_per_workspace() {
        let rt = runtime();
        rt.set_tool_policy(
            DEFAULT_WORKSPACE,
            ToolPolicy::with_allowlist(["ticket.list"]),
        );

        let err = rt
            .call(
                "agent-1",
                &json!({ "name": "ticket.create", "arguments": { "title": "Ditolak" } }),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, "tool_denied");

        let m = rt.metrics_for(DEFAULT_WORKSPACE);
        assert_eq!(m.policy_denied, 1);
        assert_eq!(m.tools_failed, 1);

        // Tool dalam allowlist tetap berjalan
        let ok = rt
            .call(
                "agent-1",
                &json!({ "name": "ticket.list", "arguments": {} }),
            )
            .await;
        assert!(ok.is_ok());
    }

    #[tokio::test]
    async fn a9_background_job_start_wait_heartbeat_cancel_isolasi_dan_piggyback_notice() {
        let rt = runtime();

        // 1. Start job cepat → langsung kembalikan job_id + poll_after_ms
        let started = rt
            .call(
                "agent-bg",
                &json!({
                    "name": "job.start",
                    "arguments": {
                        "program": "sh",
                        "args": ["-c", "echo selesai-a9"],
                        "label": "check-a9",
                        "timeout_ms": 10000
                    }
                }),
            )
            .await
            .unwrap();
        let jid = started["job_id"].as_str().unwrap().to_string();
        assert_eq!(started["status"], "running");
        assert!(started["poll_after_ms"].as_i64().unwrap() > 0);

        // 2. job.wait bangun saat selesai dan memuat output_tail
        let waited = rt
            .call(
                "agent-bg",
                &json!({
                    "name": "job.wait",
                    "arguments": { "job_id": jid, "max_wait_ms": 5000 }
                }),
            )
            .await
            .unwrap();
        assert_eq!(waited["status"], "succeeded");
        assert_eq!(waited["heartbeat"], false);
        assert_eq!(waited["exit_code"], 0);
        assert!(
            waited["output_tail"]
                .as_str()
                .unwrap()
                .contains("selesai-a9")
        );

        // 3. Piggyback completion notice muncul di pending_notices_for_workspace (sekali kirim)
        let notices = pending_notices_for_workspace(&rt, DEFAULT_WORKSPACE, "agent-bg");
        assert!(
            notices
                .iter()
                .any(|n| n["kind"] == "job.completed" && n["job_id"] == jid)
        );
        assert!(pending_notices_for_workspace(&rt, DEFAULT_WORKSPACE, "agent-bg").is_empty());

        // 4. Isolasi workspace: workspace lain tidak bisa membaca job_id milik DEFAULT_WORKSPACE
        let cross = rt
            .call_in_workspace(
                "ws-lain",
                "agent-bg",
                &json!({ "name": "job.status", "arguments": { "job_id": jid } }),
            )
            .await;
        assert!(cross.is_err());

        // 5. Job lambat → job.wait singkat mengembalikan heartbeat=true → lalu job.cancel
        let slow = rt
            .call(
                "agent-bg",
                &json!({
                    "name": "job.start",
                    "arguments": {
                        "program": "sh",
                        "args": ["-c", "sleep 5"],
                        "label": "slow-verify"
                    }
                }),
            )
            .await
            .unwrap();
        let slow_id = slow["job_id"].as_str().unwrap().to_string();

        let hb = rt
            .call(
                "agent-bg",
                &json!({
                    "name": "job.wait",
                    "arguments": { "job_id": slow_id, "max_wait_ms": 80 }
                }),
            )
            .await
            .unwrap();
        assert_eq!(hb["status"], "running");
        assert_eq!(hb["heartbeat"], true);

        rt.call(
            "agent-bg",
            &json!({ "name": "job.cancel", "arguments": { "job_id": slow_id } }),
        )
        .await
        .unwrap();
        let done_cancel = rt
            .call(
                "agent-bg",
                &json!({
                    "name": "job.wait",
                    "arguments": { "job_id": slow_id, "max_wait_ms": 3000 }
                }),
            )
            .await
            .unwrap();
        assert_eq!(done_cancel["status"], "cancelled");

        // 6. job.list menampilkan kedua job di workspace ini
        let listed = rt
            .call("agent-bg", &json!({ "name": "job.list", "arguments": {} }))
            .await
            .unwrap();
        assert_eq!(listed["jobs"].as_array().unwrap().len(), 2);
    }
}
