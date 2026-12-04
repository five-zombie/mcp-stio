//! Tool registry (T-1.1), admission + queue (T-1.2–T-1.4), dispatcher tiket
//! (T-1.5), plan hidup (T-1.9/D23), anti-livelock (T-1.10/D24), metrics (T-1.7).

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use rusqlite::params;
use serde_json::{Value, json};

use mcp_studio_core::queue::{Job, Queue, QueueConfig, ToolFailure};
use mcp_studio_core::tickets as domain;
use mcp_studio_storage::tickets as repo;
use mcp_studio_storage::tickets::{DEFAULT_WORKSPACE, TicketError};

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
];

pub struct ToolDef {
    pub name: &'static str,
    pub description: &'static str,
}

/// Wrapper async untuk axum handler.
pub async fn call_agent(
    rt: &Arc<ToolRuntime>,
    agent_id: &str,
    params: &Value,
) -> Result<Value, ToolFailure> {
    rt.call(agent_id, params).await
}

pub fn tools_list_json() -> Value {
    json!({
        "tools": TOOLS.iter().map(|t| json!({
            "name": t.name,
            "description": t.description,
            "inputSchema": { "type": "object" }
        })).collect::<Vec<_>>()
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

/// Konteks eksekusi tool (dibagikan ke worker queue).
pub struct ToolRuntime {
    pub db: Mutex<mcp_studio_storage::db::Db>,
    pub metrics: Metrics,
    pub max_contract_mutations: u32,
    pub lease_ms: i64,
    pub timeout_ms: i64,
    pub ping_pong_window_ms: i64,
    pub ping_pong_threshold: u32,
    pub queue: OnceLock<Arc<Queue>>,
}

impl ToolRuntime {
    pub fn new(db: mcp_studio_storage::db::Db, timeout_ms: i64) -> Arc<ToolRuntime> {
        Arc::new(ToolRuntime {
            db: Mutex::new(db),
            metrics: Metrics::default(),
            max_contract_mutations: 2,
            lease_ms: 30 * 60 * 1000,
            timeout_ms,
            ping_pong_window_ms: 180_000,
            ping_pong_threshold: 3,
            queue: OnceLock::new(),
        })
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

        let result = self.dispatch_args(&job.tool, &job.agent_id, &job.args, &job.call_id);

        let now2 = now_ms();
        match &result {
            Ok(_) => {
                self.metrics.tools_succeeded.fetch_add(1, Ordering::Relaxed);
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

    /// Entry point tools/call dari MCP (T-1.4 admission + idempotency).
    pub async fn call(&self, agent_id: &str, args: &Value) -> Result<Value, ToolFailure> {
        self.metrics.tools_total.fetch_add(1, Ordering::Relaxed);

        let tool = args
            .get("name")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ToolFailure::new("invalid_params", "field name wajib ada"))?
            .to_string();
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

        // Idempotency (T-1.4): key sama → balas state pemanggilan pertama.
        if let Some(key) = &idempotency_key {
            let existing = {
                let conn = mcp_studio_core::lock(&self.db);
                repo::find_by_idempotency(conn.conn(), DEFAULT_WORKSPACE, key)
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
            workspace_id: DEFAULT_WORKSPACE.into(),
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

    /// Router argumen → handler tiket (sync; SQLite ops cepat).
    fn dispatch_args(
        &self,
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
                let t = repo::create_ticket(
                    conn,
                    DEFAULT_WORKSPACE,
                    &title,
                    &desc,
                    &scope,
                    expires,
                    now,
                )
                .map_err(fail)?;
                Ok(json!({ "ticket_id": t.id, "state": t.state, "plan_version": t.plan_version }))
            }
            "ticket.claim" => {
                let tid = arg("ticket_id")
                    .ok_or_else(|| ToolFailure::new("invalid_params", "ticket_id wajib"))?;
                match repo::try_claim(conn, DEFAULT_WORKSPACE, &tid, agent_id, now, self.lease_ms)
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
                    DEFAULT_WORKSPACE,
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
                    let stale = repo::commit_stale_check(conn, DEFAULT_WORKSPACE, &tid, &[])
                        .map_err(fail)?;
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
                        repo::commit_stale_check(conn, DEFAULT_WORKSPACE, &tid, &bases)
                            .map_err(fail)?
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
                    DEFAULT_WORKSPACE,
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
                    repo::list_tickets(conn, DEFAULT_WORKSPACE, state.as_deref()).map_err(fail)?;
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
                    .query_map(params![DEFAULT_WORKSPACE, tid], |r| {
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
                    && repo::contract_hash_unchanged(conn, DEFAULT_WORKSPACE, &tid, &symbol, h)
                        .map_err(fail)?
                {
                    let existing = repo::get_contract(conn, DEFAULT_WORKSPACE, &tid, &symbol)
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
                repo::check_contract_budget(
                    conn,
                    DEFAULT_WORKSPACE,
                    &tid,
                    self.max_contract_mutations,
                )
                .map_err(fail)?;

                let contract = match &public_hash {
                    Some(h) => repo::upsert_contract_hashed(
                        conn,
                        DEFAULT_WORKSPACE,
                        &tid,
                        &repo::ContractWrite {
                            symbol: &symbol,
                            kind: &kind,
                            signature_json: &signature,
                            public_hash: h,
                        },
                        now,
                    )
                    .map_err(fail)?,
                    None => repo::upsert_contract(
                        conn,
                        DEFAULT_WORKSPACE,
                        &tid,
                        &symbol,
                        &kind,
                        &signature,
                        now,
                    )
                    .map_err(fail)?,
                };
                let plan_version = repo::get_ticket(conn, DEFAULT_WORKSPACE, &tid)
                    .map_err(fail)?
                    .ok_or_else(|| ToolFailure::new("not_found", "tiket hilang"))?
                    .plan_version;

                // Plan hidup: propagasi ke pemakai formal + read-edge (D23).
                let refs = repo::refs_to(conn, DEFAULT_WORKSPACE, &tid).map_err(fail)?;
                let readers = repo::readers_of(conn, DEFAULT_WORKSPACE, &tid).map_err(fail)?;
                let actions =
                    domain::plan_propagation(&tid, &symbol, plan_version as u32, &refs, &readers);
                repo::apply_propagation(
                    conn,
                    DEFAULT_WORKSPACE,
                    &tid,
                    &symbol,
                    plan_version,
                    &actions,
                    now,
                )
                .map_err(fail)?;

                // Ping-pong breaker (D24).
                let events = repo::recent_contract_mutations(
                    conn,
                    DEFAULT_WORKSPACE,
                    self.ping_pong_window_ms,
                    now,
                )
                .map_err(fail)?;
                if let Some((a, b)) = domain::detect_ping_pong(
                    &events,
                    self.ping_pong_window_ms,
                    self.ping_pong_threshold,
                ) {
                    repo::freeze_ping_pong(conn, DEFAULT_WORKSPACE, &a, &b, now).map_err(fail)?;
                    return Ok(json!({
                        "contract_version": contract.version,
                        "version_bumped": true,
                        "frozen": true,
                        "message": format!("ping-pong terdeteksi antara {a} dan {b}; keduanya dibekukan dan dieskalasi"),
                    }));
                }

                Ok(
                    json!({ "contract_version": contract.version, "version_bumped": true, "plan_version_propagated": true, "notified": actions.len() }),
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
                repo::add_ref(conn, DEFAULT_WORKSPACE, &tid, &rt, &symbol, &note, now)
                    .map_err(fail)?;
                Ok(json!({ "ok": true }))
            }
            "ticket.read" => {
                let tid = arg("ticket_id")
                    .ok_or_else(|| ToolFailure::new("invalid_params", "ticket_id wajib"))?;
                // reader = tiket aktif milik agen (claimed/in_progress/unfinished pertama)
                let reader = repo::list_tickets(conn, DEFAULT_WORKSPACE, None)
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
                    acked = repo::ack_by_reading(conn, DEFAULT_WORKSPACE, reader_id, &tid, now)
                        .map_err(fail)?;
                } else {
                    repo::record_read(
                        conn,
                        DEFAULT_WORKSPACE,
                        &format!("agent:{agent_id}"),
                        &tid,
                        now,
                    )
                    .map_err(fail)?;
                }
                let plan = repo::get_ticket(conn, DEFAULT_WORKSPACE, &tid)
                    .map_err(fail)?
                    .ok_or_else(|| ToolFailure::new("not_found", "tiket tidak ditemukan"))?;
                let contracts =
                    repo::list_contracts(conn, DEFAULT_WORKSPACE, &tid).map_err(fail)?;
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
                let owned: Vec<String> = repo::list_tickets(conn, DEFAULT_WORKSPACE, None)
                    .map_err(fail)?
                    .into_iter()
                    .filter(|t| t.owner_agent.as_deref() == Some(agent_id))
                    .map(|t| t.id)
                    .collect();
                let notices =
                    repo::pending_notices(conn, DEFAULT_WORKSPACE, &owned).map_err(fail)?;
                let mut stale = Vec::new();
                for t in &owned {
                    stale.extend(
                        repo::commit_stale_check(conn, DEFAULT_WORKSPACE, t, &[]).map_err(fail)?,
                    );
                }
                Ok(
                    json!({ "notices": notices.iter().map(notice_json).collect::<Vec<_>>(), "stale": stale }),
                )
            }
            "ticket.notices" => {
                let owned: Vec<String> = repo::list_tickets(conn, DEFAULT_WORKSPACE, None)
                    .map_err(fail)?
                    .into_iter()
                    .filter(|t| t.owner_agent.as_deref() == Some(agent_id))
                    .map(|t| t.id)
                    .collect();
                let notices =
                    repo::pending_notices(conn, DEFAULT_WORKSPACE, &owned).map_err(fail)?;
                Ok(json!({ "notices": notices.iter().map(notice_json).collect::<Vec<_>>() }))
            }
            "ticket.freeze" => {
                let tid = arg("ticket_id")
                    .ok_or_else(|| ToolFailure::new("invalid_params", "ticket_id wajib"))?;
                let reason = arg("reason").unwrap_or_else(|| "manual".into());
                let t = repo::get_ticket(conn, DEFAULT_WORKSPACE, &tid)
                    .map_err(fail)?
                    .ok_or_else(|| ToolFailure::new("not_found", "tiket tidak ditemukan"))?;
                repo::audit(
                    conn,
                    "oauth",
                    Some(agent_id),
                    "ticket.freeze",
                    Some(DEFAULT_WORKSPACE),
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
                    rusqlite::params![reason, now, DEFAULT_WORKSPACE, t.id],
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
                    DEFAULT_WORKSPACE,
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
            other => Err(ToolFailure::new(
                "tool_not_found",
                format!("tool '{other}' tidak terdaftar"),
            )),
        }
    }
}

/// Notice piggyback: kumpulkan notice pending milik agen (D23).
pub fn pending_notices_for(rt: &ToolRuntime, agent_id: &str) -> Vec<Value> {
    let conn = mcp_studio_core::lock(&rt.db);
    let owned: Vec<String> = repo::list_tickets(conn.conn(), DEFAULT_WORKSPACE, None)
        .unwrap_or_default()
        .into_iter()
        .filter(|t| t.owner_agent.as_deref() == Some(agent_id))
        .map(|t| t.id)
        .collect();
    repo::pending_notices(conn.conn(), DEFAULT_WORKSPACE, &owned)
        .unwrap_or_default()
        .iter()
        .map(notice_json)
        .collect()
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
}
