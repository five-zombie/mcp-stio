//! Repository tiket (T-1.5) + plan hidup (D23/T-1.9) + anti-livelock (D24/T-1.10)
//! + tool_calls + audit.
//!
//! Semua fungsi mengambil `&Connection`; transaksi manual via
//! `BEGIN IMMEDIATE`/`COMMIT` untuk klaim atomik dan transisi.
//! Isolasi workspace: setiap query difilter `workspace_id`; FK komposit
//! mencegah dependency/lock/refs/contracts lintas workspace.

use rusqlite::{Connection, OptionalExtension, params};

use crate::db::DbError;
use mcp_studio_core::tickets::{
    Actor, CurrentContract, MutationEvent, NoticeKind, PropagationAction, ReadRow, RefRow,
    TicketState, can_transition, plan_propagation, stale_refs,
};

/// ID pendek: prefix + 12 byte random hex.
pub fn new_id(prefix: &str) -> String {
    let mut bytes = [0u8; 12];
    use rand::RngCore;
    rand::rng().fill_bytes(&mut bytes);
    format!("{prefix}_{}", hex::encode(bytes))
}

pub const DEFAULT_WORKSPACE: &str = "ws-dev-0001";

#[derive(Debug, Clone)]
pub struct Ticket {
    pub id: String,
    pub workspace_id: String,
    pub title: String,
    pub description: String,
    pub state: String,
    pub owner_agent: Option<String>,
    pub scope_json: String,
    pub claim_expires_at: Option<i64>,
    pub expires_at: Option<i64>,
    pub plan_version: i64,
    pub contract_mutations: i64,
    pub plan_frozen: bool,
    pub plan_frozen_reason: String,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone)]
pub struct Contract {
    pub ticket_id: String,
    pub symbol: String,
    pub kind: String,
    pub signature_json: String,
    pub version: i64,
    /// Hash permukaan publik dari AST (D24 #3); kosong bila belum tervalidasi.
    pub public_hash: String,
}

#[derive(Debug, Clone)]
pub struct Notice {
    pub id: String,
    pub ticket_id: String,
    pub from_ticket: String,
    pub symbol: String,
    pub kind: String,
    pub message: String,
    pub state: String,
    pub created_at: i64,
}

#[derive(Debug, Clone)]
pub struct ToolCall {
    pub id: String,
    pub workspace_id: String,
    pub ticket_id: Option<String>,
    pub agent_id: Option<String>,
    pub tool_name: String,
    pub state: String,
    pub idempotency_key: Option<String>,
    pub deadline_at: Option<i64>,
    pub created_at: i64,
    pub started_at: Option<i64>,
    pub finished_at: Option<i64>,
    pub error_code: Option<String>,
}

#[derive(Debug)]
pub enum TicketError {
    Db(DbError),
    NotFound,
    ClaimBlocked { dependency: String },
    InvalidTransition { from: String, to: String },
    Frozen(String),
    ContractNotFound,
    RefNotFound,
    Duplicate(String),
}

impl std::fmt::Display for TicketError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TicketError::Db(e) => write!(f, "{e}"),
            TicketError::NotFound => write!(f, "tiket tidak ditemukan"),
            TicketError::ClaimBlocked { dependency } => {
                write!(f, "tiket terblokir: dependency '{dependency}' belum done")
            }
            TicketError::InvalidTransition { from, to } => {
                write!(f, "transisi tidak valid: {from} → {to}")
            }
            TicketError::Frozen(msg) => write!(f, "{msg}"),
            TicketError::ContractNotFound => write!(f, "kontrak tidak ditemukan"),
            TicketError::RefNotFound => write!(f, "referensi tidak ditemukan"),
            TicketError::Duplicate(m) => write!(f, "{m}"),
        }
    }
}

fn from_db(e: DbError) -> TicketError {
    TicketError::Db(e)
}

impl From<DbError> for TicketError {
    fn from(e: DbError) -> Self {
        TicketError::Db(e)
    }
}

/// Pemetaan rusqlite → DbError untuk query map/map_err (constraint/busy/lain).
fn db_err(e: rusqlite::Error) -> DbError {
    match e {
        rusqlite::Error::SqliteFailure(ef, msg) => match ef.code {
            rusqlite::ErrorCode::ConstraintViolation => DbError::Constraint,
            rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked => {
                DbError::Busy
            }
            _ => DbError::Sql(msg.unwrap_or_else(|| ef.to_string())),
        },
        other => DbError::Sql(other.to_string()),
    }
}

// ---------------------------------------------------------------- tiket dasar

pub fn create_ticket(
    conn: &Connection,
    ws: &str,
    title: &str,
    description: &str,
    scope_json: &str,
    expires_at: Option<i64>,
    now: i64,
) -> Result<Ticket, TicketError> {
    let id = new_id("t");
    conn.execute(
        "INSERT INTO tickets (id, workspace_id, title, description, state, scope_json,
             expires_at, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, 'open', ?5, ?6, ?7, ?7)",
        params![id, ws, title, description, scope_json, expires_at, now],
    )
    .map_err(|e| from_db(db_err(e)))?;
    audit(
        conn,
        "system",
        None,
        "ticket.create",
        Some(ws),
        Some("ticket"),
        Some(&id),
        &format!(r#"{{"title":{}}}"#, serde_json_string(title)),
        now,
    )?;
    get_ticket(conn, ws, &id)?.ok_or(TicketError::NotFound)
}

fn serde_json_string(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| "\"\"".into())
}

pub fn get_ticket(conn: &Connection, ws: &str, id: &str) -> Result<Option<Ticket>, TicketError> {
    conn.query_row(
        "SELECT id, workspace_id, title, description, state, owner_agent, scope_json,
                claim_expires_at, expires_at, plan_version, contract_mutations,
                plan_frozen, plan_frozen_reason, created_at, updated_at
         FROM tickets WHERE workspace_id = ?1 AND id = ?2",
        params![ws, id],
        row_to_ticket,
    )
    .optional()
    .map_err(|e| from_db(db_err(e)))
}

fn row_to_ticket(row: &rusqlite::Row) -> rusqlite::Result<Ticket> {
    Ok(Ticket {
        id: row.get(0)?,
        workspace_id: row.get(1)?,
        title: row.get(2)?,
        description: row.get(3)?,
        state: row.get(4)?,
        owner_agent: row.get(5)?,
        scope_json: row.get(6)?,
        claim_expires_at: row.get(7)?,
        expires_at: row.get(8)?,
        plan_version: row.get(9)?,
        contract_mutations: row.get(10)?,
        plan_frozen: row.get::<_, i64>(11)? != 0,
        plan_frozen_reason: row.get(12)?,
        created_at: row.get(13)?,
        updated_at: row.get(14)?,
    })
}

pub fn list_tickets(
    conn: &Connection,
    ws: &str,
    state: Option<&str>,
) -> Result<Vec<Ticket>, TicketError> {
    let mut stmt = conn
        .prepare(
            "SELECT id, workspace_id, title, description, state, owner_agent, scope_json,
                    claim_expires_at, expires_at, plan_version, contract_mutations,
                    plan_frozen, plan_frozen_reason, created_at, updated_at
             FROM tickets WHERE workspace_id = ?1 AND (?2 IS NULL OR state = ?2)
             ORDER BY created_at DESC LIMIT 500",
        )
        .map_err(|e| from_db(db_err(e)))?;
    let rows = stmt
        .query_map(params![ws, state], row_to_ticket)
        .map_err(|e| from_db(db_err(e)))?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|e| from_db(db_err(e)))
}

/// Transisi state dengan validasi tabel transisi + audit (T-1.5).
#[allow(clippy::too_many_arguments)]
pub fn transition(
    conn: &Connection,
    ws: &str,
    ticket_id: &str,
    to: TicketState,
    actor: Actor,
    actor_id: Option<&str>,
    reason: &str,
    now: i64,
) -> Result<Ticket, TicketError> {
    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|e| from_db(db_err(e)))?;
    let result = transition_inner(conn, ws, ticket_id, to, actor, actor_id, reason, now);
    commit_or_rollback(conn, result)
}

/// Inti transisi tanpa manajemen transaksi — dipakai ulang oleh propagasi
/// agar bisa dibungkus satu transaksi dengan `upsert_contract` (F2c).
#[allow(clippy::too_many_arguments)]
fn transition_inner(
    conn: &Connection,
    ws: &str,
    ticket_id: &str,
    to: TicketState,
    actor: Actor,
    actor_id: Option<&str>,
    reason: &str,
    now: i64,
) -> Result<Ticket, TicketError> {
    let t = get_ticket(conn, ws, ticket_id)?.ok_or(TicketError::NotFound)?;
    let from = TicketState::parse(&t.state).ok_or(TicketError::NotFound)?;
    if !can_transition(from, to, actor) {
        return Err(TicketError::InvalidTransition {
            from: from.as_str().to_string(),
            to: to.as_str().to_string(),
        });
    }
    let owner = match to {
        TicketState::Open => None,
        _ => t.owner_agent.clone(),
    };
    conn.execute(
        "UPDATE tickets SET state = ?1, owner_agent = ?2, updated_at = ?3
         WHERE workspace_id = ?4 AND id = ?5",
        params![to.as_str(), owner, now, ws, ticket_id],
    )
    .map_err(|e| from_db(db_err(e)))?;
    audit(
        conn,
        if actor == Actor::System {
            "system"
        } else {
            "oauth"
        },
        actor_id,
        "ticket.transition",
        Some(ws),
        Some("ticket"),
        Some(ticket_id),
        &serde_json::json!({
            "from": from.as_str(), "to": to.as_str(), "reason": reason
        })
        .to_string(),
        now,
    )?;
    get_ticket(conn, ws, ticket_id)?.ok_or(TicketError::NotFound)
}

fn commit_or_rollback<T>(
    conn: &Connection,
    result: Result<T, TicketError>,
) -> Result<T, TicketError> {
    match result {
        Ok(v) => {
            conn.execute_batch("COMMIT;")
                .map_err(|e| from_db(db_err(e)))?;
            Ok(v)
        }
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK;");
            Err(e)
        }
    }
}

/// Klaim atomik (T-1.5): hanya satu agen yang menang; dependency harus done.
pub fn try_claim(
    conn: &Connection,
    ws: &str,
    ticket_id: &str,
    agent_id: &str,
    now: i64,
    lease_ms: i64,
) -> Result<Option<Ticket>, TicketError> {
    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|e| from_db(db_err(e)))?;
    let result = (|| {
        let t = get_ticket(conn, ws, ticket_id)?.ok_or(TicketError::NotFound)?;
        if t.state != "open" {
            return Ok(None); // klaim ganda: kalah, bukan sukses palsu
        }
        // dependency belum selesai → klaim diblokir
        let mut stmt = conn
            .prepare(
                "SELECT d.depends_on_id, t2.state
                 FROM ticket_dependencies d
                 JOIN tickets t2 ON t2.workspace_id = d.workspace_id AND t2.id = d.depends_on_id
                 WHERE d.workspace_id = ?1 AND d.ticket_id = ?2",
            )
            .map_err(|e| from_db(db_err(e)))?;
        let deps: Vec<(String, String)> = stmt
            .query_map(params![ws, ticket_id], |r| Ok((r.get(0)?, r.get(1)?)))
            .map_err(|e| from_db(db_err(e)))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| from_db(db_err(e)))?;
        for (dep_id, dep_state) in &deps {
            if dep_state != "done" {
                return Err(TicketError::ClaimBlocked {
                    dependency: dep_id.clone(),
                });
            }
        }

        conn.execute(
            "UPDATE tickets SET state = 'claimed', owner_agent = ?1,
                 claim_expires_at = ?2, updated_at = ?3
             WHERE workspace_id = ?4 AND id = ?5 AND state = 'open'",
            params![agent_id, now + lease_ms, now, ws, ticket_id],
        )
        .map_err(|e| from_db(db_err(e)))?;
        audit(
            conn,
            "oauth",
            Some(agent_id),
            "ticket.claim",
            Some(ws),
            Some("ticket"),
            Some(ticket_id),
            "{}",
            now,
        )?;
        get_ticket(conn, ws, ticket_id)
    })();
    commit_or_rollback(conn, result)
}

/// Perpanjang lease klaim; false bila tiket bukan milik agen atau sudah lepas.
pub fn renew_lease(
    conn: &Connection,
    ws: &str,
    ticket_id: &str,
    agent_id: &str,
    now: i64,
    lease_ms: i64,
) -> Result<bool, TicketError> {
    let n = conn
        .execute(
            "UPDATE tickets SET claim_expires_at = ?1, updated_at = ?1
             WHERE workspace_id = ?2 AND id = ?3 AND owner_agent = ?4
               AND state IN ('claimed','in_progress')",
            params![now + lease_ms, ws, ticket_id, agent_id],
        )
        .map_err(|e| from_db(db_err(e)))?;
    Ok(n > 0)
}

/// Janitor (D16): lepaskan klaim kedaluwarsa; hapus tiket expired open/blocked/cancelled.
pub fn janitor_run(conn: &Connection, now: i64) -> Result<(u32, u32), TicketError> {
    let released = conn
        .execute(
            "UPDATE tickets SET state = 'open', owner_agent = NULL, updated_at = ?1
             WHERE claim_expires_at IS NOT NULL AND claim_expires_at < ?1
               AND state IN ('claimed','in_progress')",
            params![now],
        )
        .map_err(|e| from_db(db_err(e)))?;
    let deleted = conn
        .execute(
            "DELETE FROM tickets
             WHERE expires_at IS NOT NULL AND expires_at < ?1
               AND state IN ('open','blocked','cancelled')",
            params![now],
        )
        .map_err(|e| from_db(db_err(e)))?;
    Ok((released as u32, deleted as u32))
}

// ---------------------------------------------------------------- dependency & lock

pub fn add_dependency(
    conn: &Connection,
    ws: &str,
    ticket_id: &str,
    depends_on_id: &str,
) -> Result<(), TicketError> {
    if ticket_id == depends_on_id {
        return Err(TicketError::Duplicate(
            "dependency siklus: self-reference".into(),
        ));
    }
    // Cek siklus: DFS dari depends_on_id; bila sampai ke ticket_id → siklus.
    if has_path(conn, ws, depends_on_id, ticket_id)? {
        return Err(TicketError::Duplicate(
            "dependency siklus terdeteksi".into(),
        ));
    }
    conn.execute(
        "INSERT INTO ticket_dependencies (workspace_id, ticket_id, depends_on_id)
         VALUES (?1, ?2, ?3)",
        params![ws, ticket_id, depends_on_id],
    )
    .map_err(|e| match e {
        rusqlite::Error::SqliteFailure(ef, _) => match ef.code {
            rusqlite::ErrorCode::ConstraintViolation => {
                TicketError::Duplicate("dependency duplikat atau lintas workspace".into())
            }
            _ => from_db(db_err(e)),
        },
        _ => from_db(db_err(e)),
    })?;
    Ok(())
}

/// DFS: apakah ada jalur dependency dari `from` menuju `target`.
fn has_path(conn: &Connection, ws: &str, from: &str, target: &str) -> Result<bool, TicketError> {
    let mut visited = std::collections::HashSet::new();
    let mut stack = vec![from.to_string()];
    while let Some(cur) = stack.pop() {
        if cur == target {
            return Ok(true);
        }
        if !visited.insert(cur.clone()) {
            continue;
        }
        let mut stmt = conn
            .prepare(
                "SELECT depends_on_id FROM ticket_dependencies
                 WHERE workspace_id = ?1 AND ticket_id = ?2",
            )
            .map_err(|e| from_db(db_err(e)))?;
        let nexts: Vec<String> = stmt
            .query_map(params![ws, cur], |r| r.get(0))
            .map_err(|e| from_db(db_err(e)))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| from_db(db_err(e)))?;
        stack.extend(nexts);
    }
    Ok(false)
}

pub fn add_lock(
    conn: &Connection,
    ws: &str,
    ticket_id: &str,
    path: &str,
    symbol: &str,
) -> Result<(), TicketError> {
    conn.execute(
        "INSERT INTO ticket_locks (workspace_id, ticket_id, path, symbol) VALUES (?1, ?2, ?3, ?4)",
        params![ws, ticket_id, path, symbol],
    )
    .map_err(|e| match e {
        rusqlite::Error::SqliteFailure(ef, _) => match ef.code {
            rusqlite::ErrorCode::ConstraintViolation => {
                TicketError::Duplicate(format!("lock '{path}#{symbol}' sudah dipegang tiket lain"))
            }
            _ => from_db(db_err(e)),
        },
        _ => from_db(db_err(e)),
    })?;
    Ok(())
}

// ---------------------------------------------------------------- kontrak & referensi (D23)

/// Set/ubah kontrak simbol. Menambah `plan_version` + `contract_mutations`
/// tiket. Pemanggil wajib cek budget/frozen dulu (lihat `check_contract_budget`).
/// Payload mutasi kontrak. `public_hash` kosong berarti belum tervalidasi AST.
pub struct ContractWrite<'a> {
    pub symbol: &'a str,
    pub kind: &'a str,
    pub signature_json: &'a str,
    pub public_hash: &'a str,
}

pub fn upsert_contract(
    conn: &Connection,
    ws: &str,
    ticket_id: &str,
    symbol: &str,
    kind: &str,
    signature_json: &str,
    now: i64,
) -> Result<Contract, TicketError> {
    let write = ContractWrite {
        symbol,
        kind,
        signature_json,
        public_hash: "",
    };
    upsert_contract_inner(conn, ws, ticket_id, &write, now)
}

/// Upsert kontrak dari AST: menaikkan versi **dan** menyimpan `public_hash`.
/// Semantic gate (refactor internal tanpa bump) dikelola pemanggil lewat
/// `contract_hash_unchanged` (D24 #3).
pub fn upsert_contract_hashed(
    conn: &Connection,
    ws: &str,
    ticket_id: &str,
    write: &ContractWrite<'_>,
    now: i64,
) -> Result<Contract, TicketError> {
    upsert_contract_inner(conn, ws, ticket_id, write, now)
}

fn upsert_contract_inner(
    conn: &Connection,
    ws: &str,
    ticket_id: &str,
    write: &ContractWrite<'_>,
    now: i64,
) -> Result<Contract, TicketError> {
    // Tiga tulis (kontrak, plan_version/mutasi, audit) harus atomik: kegagalan
    // di tengah tidak boleh meninggalkan kontrak ter-update tanpa audit/versi.
    let tx = conn
        .unchecked_transaction()
        .map_err(|e| from_db(db_err(e)))?;
    let contract = upsert_contract_tx(&tx, ws, ticket_id, write, now)?;
    tx.commit().map_err(|e| from_db(db_err(e)))?;
    Ok(contract)
}

/// Inti upsert kontrak + audit tanpa manajemen transaksi. Dipakai
/// `upsert_contract_inner` dan `commit_contract_change` (upsert + propagasi
/// dalam satu transaksi; F2c).
fn upsert_contract_tx(
    conn: &Connection,
    ws: &str,
    ticket_id: &str,
    write: &ContractWrite<'_>,
    now: i64,
) -> Result<Contract, TicketError> {
    conn.execute(
        "INSERT INTO ticket_contracts
             (workspace_id, ticket_id, symbol, kind, signature_json, public_hash, version)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1)
         ON CONFLICT (workspace_id, ticket_id, symbol)
         DO UPDATE SET kind = ?4, signature_json = ?5, public_hash = ?6, version = version + 1",
        params![
            ws,
            ticket_id,
            write.symbol,
            write.kind,
            write.signature_json,
            write.public_hash
        ],
    )
    .map_err(|e| from_db(db_err(e)))?;
    conn.execute(
        "UPDATE tickets SET plan_version = plan_version + 1,
             contract_mutations = contract_mutations + 1, updated_at = ?1
         WHERE workspace_id = ?2 AND id = ?3",
        params![now, ws, ticket_id],
    )
    .map_err(|e| from_db(db_err(e)))?;
    audit(
        conn,
        "oauth",
        None,
        "ticket.contract_changed",
        Some(ws),
        Some("ticket"),
        Some(ticket_id),
        &serde_json::json!({
            "symbol": write.symbol,
            "kind": write.kind,
            "triggered_by": last_contract_mutator(conn, ws, ticket_id)?,
        })
        .to_string(),
        now,
    )?;
    let contract =
        get_contract(conn, ws, ticket_id, write.symbol)?.ok_or(TicketError::ContractNotFound)?;
    Ok(contract)
}

/// Tiket yang terakhir mengubah kontrak selain `ticket_id` — dipakai sebagai
/// `triggered_by` oleh ping-pong breaker (D24). Deteksi berbasis riwayat audit
/// (bukan notice, yang bisa di-ack sebelum agen sempat bermutasi): mutasi
/// bergantian cepat antar dua tiket = indikasi ping-pong.
fn last_contract_mutator(
    conn: &Connection,
    ws: &str,
    ticket_id: &str,
) -> Result<Option<String>, TicketError> {
    conn.query_row(
        "SELECT target_id FROM audit_log
         WHERE workspace_id = ?1 AND action = 'ticket.contract_changed'
           AND target_id IS NOT NULL AND target_id != ?2
         ORDER BY created_at DESC, rowid DESC LIMIT 1",
        params![ws, ticket_id],
        |r| r.get::<_, String>(0),
    )
    .optional()
    .map_err(|e| from_db(db_err(e)))
}

/// True bila kontrak simbol sudah tersimpan dengan `public_hash` yang sama —
/// dasar semantic AST gate (D24 #3): refactor internal tidak menaikkan versi.
pub fn contract_hash_unchanged(
    conn: &Connection,
    ws: &str,
    ticket_id: &str,
    symbol: &str,
    public_hash: &str,
) -> Result<bool, TicketError> {
    if public_hash.is_empty() {
        return Ok(false);
    }
    match get_contract(conn, ws, ticket_id, symbol)? {
        Some(c) => Ok(c.public_hash == public_hash),
        None => Ok(false),
    }
}

pub fn get_contract(
    conn: &Connection,
    ws: &str,
    ticket_id: &str,
    symbol: &str,
) -> Result<Option<Contract>, TicketError> {
    conn.query_row(
        "SELECT ticket_id, symbol, kind, signature_json, version, public_hash
         FROM ticket_contracts WHERE workspace_id = ?1 AND ticket_id = ?2 AND symbol = ?3",
        params![ws, ticket_id, symbol],
        |r| {
            Ok(Contract {
                ticket_id: r.get(0)?,
                symbol: r.get(1)?,
                kind: r.get(2)?,
                signature_json: r.get(3)?,
                version: r.get(4)?,
                public_hash: r.get(5)?,
            })
        },
    )
    .optional()
    .map_err(|e| from_db(db_err(e)))
}

pub fn list_contracts(
    conn: &Connection,
    ws: &str,
    ticket_id: &str,
) -> Result<Vec<Contract>, TicketError> {
    let mut stmt = conn
        .prepare(
            "SELECT ticket_id, symbol, kind, signature_json, version, public_hash
             FROM ticket_contracts WHERE workspace_id = ?1 AND ticket_id = ?2 ORDER BY symbol",
        )
        .map_err(|e| from_db(db_err(e)))?;
    let rows = stmt
        .query_map(params![ws, ticket_id], |r| {
            Ok(Contract {
                ticket_id: r.get(0)?,
                symbol: r.get(1)?,
                kind: r.get(2)?,
                signature_json: r.get(3)?,
                version: r.get(4)?,
                public_hash: r.get(5)?,
            })
        })
        .map_err(|e| from_db(db_err(e)))?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|e| from_db(db_err(e)))
}

/// Versi kontrak AKTUAL untuk semua ref milik tiket — dipakai
/// `base_versions` stale check (D24).
pub fn current_contract_versions_for_refs(
    conn: &Connection,
    ws: &str,
    ticket_id: &str,
) -> Result<Vec<CurrentContract>, TicketError> {
    let mut stmt = conn
        .prepare(
            "SELECT r.ref_ticket_id, r.symbol, COALESCE(c.version, 1)
             FROM ticket_refs r
             LEFT JOIN ticket_contracts c
               ON c.workspace_id = r.workspace_id
              AND c.ticket_id = r.ref_ticket_id
              AND c.symbol = r.symbol
             WHERE r.workspace_id = ?1 AND r.ticket_id = ?2",
        )
        .map_err(|e| from_db(db_err(e)))?;
    let rows = stmt
        .query_map(params![ws, ticket_id], |r| {
            Ok(CurrentContract {
                ticket_id: r.get(0)?,
                symbol: r.get(1)?,
                version: r.get(2)?,
            })
        })
        .map_err(|e| from_db(db_err(e)))?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|e| from_db(db_err(e)))
}

/// Tambah referensi pemakaian; baseline = versi kontrak target saat ini.
pub fn add_ref(
    conn: &Connection,
    ws: &str,
    ticket_id: &str,
    ref_ticket_id: &str,
    symbol: &str,
    note: &str,
    now: i64,
) -> Result<(), TicketError> {
    if ticket_id == ref_ticket_id {
        return Err(TicketError::Duplicate(
            "ref ke diri sendiri tidak bermakna".into(),
        ));
    }
    let baseline = get_ticket(conn, ws, ref_ticket_id)?
        .ok_or(TicketError::NotFound)?
        .plan_version;
    conn.execute(
        "INSERT INTO ticket_refs (workspace_id, ticket_id, ref_ticket_id, symbol, baseline_version, note)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![ws, ticket_id, ref_ticket_id, symbol, baseline, note],
    )
    .map_err(|e| match e {
        rusqlite::Error::SqliteFailure(ef, _) => match ef.code {
            rusqlite::ErrorCode::ConstraintViolation => {
                TicketError::Duplicate("ref duplikat atau lintas workspace".into())
            }
            _ => from_db(db_err(e)),
        },
        _ => from_db(db_err(e)),
    })?;
    audit(
        conn,
        "oauth",
        None,
        "ticket.ref_added",
        Some(ws),
        Some("ticket"),
        Some(ticket_id),
        &serde_json::json!({ "ref": ref_ticket_id, "symbol": symbol, "baseline": baseline })
            .to_string(),
        now,
    )?;
    Ok(())
}

/// Read-edge (D23): catat bacaan; last_version = plan_version tiket yang dibaca.
pub fn record_read(
    conn: &Connection,
    ws: &str,
    reader_ticket: &str,
    read_ticket: &str,
    now: i64,
) -> Result<(), TicketError> {
    let version = get_ticket(conn, ws, read_ticket)?
        .map(|t| t.plan_version)
        .ok_or(TicketError::NotFound)?;
    conn.execute(
        "INSERT INTO ticket_reads (workspace_id, reader_ticket, read_ticket, last_version, read_at)
         VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT (workspace_id, reader_ticket, read_ticket)
         DO UPDATE SET last_version = ?4, read_at = ?5",
        params![ws, reader_ticket, read_ticket, version, now],
    )
    .map_err(|e| from_db(db_err(e)))?;
    Ok(())
}

// ---------------------------------------------------------------- propagasi (D23)

/// Refs keluar milik tiket (pemakai → target) dengan state pemakai.
pub fn refs_of(conn: &Connection, ws: &str, ticket_id: &str) -> Result<Vec<RefRow>, TicketError> {
    let mut stmt = conn
        .prepare(
            "SELECT r.ticket_id, r.ref_ticket_id, r.symbol, r.baseline_version, t2.state
             FROM ticket_refs r
             JOIN tickets t2 ON t2.workspace_id = r.workspace_id AND t2.id = r.ticket_id
             WHERE r.workspace_id = ?1 AND r.ticket_id = ?2",
        )
        .map_err(|e| from_db(db_err(e)))?;
    let rows = stmt
        .query_map(params![ws, ticket_id], |r| {
            let state: String = r.get(4)?;
            Ok(RefRow {
                ticket_id: r.get(0)?,
                ref_ticket_id: r.get(1)?,
                symbol: r.get(2)?,
                baseline_version: r.get(3)?,
                consumer_state: TicketState::parse(&state).unwrap_or(TicketState::Open),
            })
        })
        .map_err(|e| from_db(db_err(e)))?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|e| from_db(db_err(e)))
}

/// Refs masuk ke tiket target — siapa yang mereferensikan tiket ini
/// (dipakai propagasi plan-hidup, D23).
pub fn refs_to(
    conn: &Connection,
    ws: &str,
    target_ticket_id: &str,
) -> Result<Vec<RefRow>, TicketError> {
    let mut stmt = conn
        .prepare(
            "SELECT r.ticket_id, r.ref_ticket_id, r.symbol, r.baseline_version, t2.state
             FROM ticket_refs r
             JOIN tickets t2 ON t2.workspace_id = r.workspace_id AND t2.id = r.ticket_id
             WHERE r.workspace_id = ?1 AND r.ref_ticket_id = ?2",
        )
        .map_err(|e| from_db(db_err(e)))?;
    let rows = stmt
        .query_map(params![ws, target_ticket_id], |r| {
            let state: String = r.get(4)?;
            Ok(RefRow {
                ticket_id: r.get(0)?,
                ref_ticket_id: r.get(1)?,
                symbol: r.get(2)?,
                baseline_version: r.get(3)?,
                consumer_state: TicketState::parse(&state).unwrap_or(TicketState::Open),
            })
        })
        .map_err(|e| from_db(db_err(e)))?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|e| from_db(db_err(e)))
}

/// Read-edge masuk ke tiket target (siapa yang pernah membaca).
pub fn readers_of(
    conn: &Connection,
    ws: &str,
    ticket_id: &str,
) -> Result<Vec<ReadRow>, TicketError> {
    let mut stmt = conn
        .prepare(
            "SELECT reader_ticket, read_ticket, last_version
             FROM ticket_reads WHERE workspace_id = ?1 AND read_ticket = ?2",
        )
        .map_err(|e| from_db(db_err(e)))?;
    let rows = stmt
        .query_map(params![ws, ticket_id], |r| {
            Ok(ReadRow {
                reader_ticket: r.get(0)?,
                read_ticket: r.get(1)?,
                last_version: r.get(2)?,
            })
        })
        .map_err(|e| from_db(db_err(e)))?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|e| from_db(db_err(e)))
}

/// Eksekusi aksi propagasi hasil `core::plan_propagation`.
pub fn apply_propagation(
    conn: &Connection,
    ws: &str,
    changed_ticket: &str,
    changed_symbol: &str,
    new_version: i64,
    actions: &[PropagationAction],
    now: i64,
) -> Result<(), TicketError> {
    for action in actions {
        match action {
            PropagationAction::Notify {
                ticket_id,
                kind,
                message,
            } => {
                insert_notice(
                    conn,
                    ws,
                    ticket_id,
                    changed_ticket,
                    changed_symbol,
                    kind.as_str(),
                    message,
                    now,
                )?;
            }
            PropagationAction::MarkUnfinished { ticket_id, reason } => {
                // sistem menyetel unfinished (dari review/done) + notice
                transition_inner(
                    conn,
                    ws,
                    ticket_id,
                    TicketState::Unfinished,
                    Actor::System,
                    None,
                    reason,
                    now,
                )?;
                insert_notice(
                    conn,
                    ws,
                    ticket_id,
                    changed_ticket,
                    changed_symbol,
                    NoticeKind::UnfinishedSet.as_str(),
                    reason,
                    now,
                )?;
            }
        }
    }
    audit(
        conn,
        "system",
        None,
        "ticket.propagation",
        Some(ws),
        Some("ticket"),
        Some(changed_ticket),
        &serde_json::json!({ "symbol": changed_symbol, "new_version": new_version, "actions": actions.len() }).to_string(),
        now,
    )?;
    Ok(())
}

// ---------------------------------------------------------------- commit kontrak (F2c)

/// Commit perubahan kontrak tiket dalam **satu transaksi**: upsert kontrak +
/// audit + propagasi (notice/`unfinished`) ke pemakai. Menutup celah audit
/// F2c: kegagalan di antara upsert dan propagasi tidak lagi bisa menaikkan
/// versi tanpa notice — keduanya atomik.
///
/// Mengembalikan kontrak hasil dan jumlah aksi propagasi (notice + unfinished).
pub fn commit_contract_change(
    conn: &Connection,
    ws: &str,
    ticket_id: &str,
    write: &ContractWrite<'_>,
    now: i64,
) -> Result<(Contract, usize), TicketError> {
    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|e| from_db(db_err(e)))?;
    let result = (|| {
        let contract = upsert_contract_tx(conn, ws, ticket_id, write, now)?;
        let plan_version = get_ticket(conn, ws, ticket_id)?
            .ok_or(TicketError::NotFound)?
            .plan_version;
        let refs = refs_to(conn, ws, ticket_id)?;
        let readers = readers_of(conn, ws, ticket_id)?;
        let actions = plan_propagation(
            ticket_id,
            write.symbol,
            plan_version as u32,
            &refs,
            &readers,
        );
        apply_propagation(
            conn,
            ws,
            ticket_id,
            write.symbol,
            plan_version,
            &actions,
            now,
        )?;
        Ok((contract, actions.len()))
    })();
    commit_or_rollback(conn, result)
}

// ---------------------------------------------------------------- notice

#[allow(clippy::too_many_arguments)]
fn insert_notice(
    conn: &Connection,
    ws: &str,
    ticket_id: &str,
    from_ticket: &str,
    symbol: &str,
    kind: &str,
    message: &str,
    now: i64,
) -> Result<String, TicketError> {
    let id = new_id("n");
    conn.execute(
        "INSERT INTO ticket_notices (id, workspace_id, ticket_id, from_ticket, symbol, kind, message, state, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'pending', ?8)",
        params![id, ws, ticket_id, from_ticket, symbol, kind, message, now],
    )
    .map_err(|e| from_db(db_err(e)))?;
    Ok(id)
}

/// Eskalasi publik (D24): notice `conflict_escalation` untuk planner.
#[allow(clippy::too_many_arguments)]
pub fn insert_notice_public(
    conn: &Connection,
    ws: &str,
    ticket_id: &str,
    from_ticket: &str,
    symbol: &str,
    kind: &str,
    message: &str,
    now: i64,
) -> Result<String, TicketError> {
    insert_notice(conn, ws, ticket_id, from_ticket, symbol, kind, message, now)
}

/// Notice pending untuk sekumpulan tiket (piggyback pada response tool).
pub fn pending_notices(
    conn: &Connection,
    ws: &str,
    ticket_ids: &[String],
) -> Result<Vec<Notice>, TicketError> {
    if ticket_ids.is_empty() {
        return Ok(Vec::new());
    }
    let placeholders = ticket_ids.iter().map(|_| "?").collect::<Vec<_>>().join(",");
    let sql = format!(
        "SELECT id, ticket_id, from_ticket, symbol, kind, message, state, created_at
         FROM ticket_notices
         WHERE workspace_id = ? AND ticket_id IN ({placeholders}) AND state = 'pending'
         ORDER BY created_at LIMIT 50"
    );
    let mut stmt = conn.prepare(&sql).map_err(|e| from_db(db_err(e)))?;
    let mut idx_params: Vec<Box<dyn rusqlite::ToSql>> = vec![Box::new(ws.to_string())];
    for t in ticket_ids {
        idx_params.push(Box::new(t.clone()));
    }
    let refs: Vec<&dyn rusqlite::ToSql> = idx_params.iter().map(|b| b.as_ref()).collect();
    let rows = stmt
        .query_map(refs.as_slice(), |r| {
            Ok(Notice {
                id: r.get(0)?,
                ticket_id: r.get(1)?,
                from_ticket: r.get(2)?,
                symbol: r.get(3)?,
                kind: r.get(4)?,
                message: r.get(5)?,
                state: r.get(6)?,
                created_at: r.get(7)?,
            })
        })
        .map_err(|e| from_db(db_err(e)))?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|e| from_db(db_err(e)))
}

/// Ack: agen membaca ulang plan tiket target → baseline ref di-update ke
/// versi terbaru dan notice terkait di-ack.
pub fn ack_by_reading(
    conn: &Connection,
    ws: &str,
    reader_ticket: &str,
    read_ticket: &str,
    now: i64,
) -> Result<u32, TicketError> {
    let version = get_ticket(conn, ws, read_ticket)?
        .ok_or(TicketError::NotFound)?
        .plan_version;
    record_read(conn, ws, reader_ticket, read_ticket, now)?;
    let n = conn
        .execute(
            "UPDATE ticket_notices SET state = 'acked'
             WHERE workspace_id = ?1 AND ticket_id = ?2 AND from_ticket = ?3 AND state = 'pending'",
            params![ws, reader_ticket, read_ticket],
        )
        .map_err(|e| from_db(db_err(e)))?;
    conn.execute(
        "UPDATE ticket_refs SET baseline_version = ?1
         WHERE workspace_id = ?2 AND ticket_id = ?3 AND ref_ticket_id = ?4",
        params![version, ws, reader_ticket, read_ticket],
    )
    .map_err(|e| from_db(db_err(e)))?;
    Ok(n as u32)
}

// ---------------------------------------------------------------- anti-livelock (D24)

/// Cek budget + frozen sebelum mutasi kontrak. Error = `ERR_CONTRACT_FROZEN`.
pub fn check_contract_budget(
    conn: &Connection,
    ws: &str,
    ticket_id: &str,
    max_mutations: u32,
) -> Result<(), TicketError> {
    let t = get_ticket(conn, ws, ticket_id)?.ok_or(TicketError::NotFound)?;
    if t.plan_frozen {
        return Err(TicketError::Frozen(format!(
            "ERR_CONTRACT_FROZEN: plan frozen ({})",
            t.plan_frozen_reason
        )));
    }
    if t.contract_mutations >= max_mutations as i64 {
        conn.execute(
            "UPDATE tickets SET plan_frozen = 1,
                 plan_frozen_reason = 'budget exhausted', updated_at = ?1
             WHERE workspace_id = ?2 AND id = ?3",
            params![now_ts(), ws, ticket_id],
        )
        .map_err(|e| from_db(db_err(e)))?;
        return Err(TicketError::Frozen(format!(
            "ERR_CONTRACT_FROZEN: Mutation budget ({}/{}) exhausted. Implement internal logic to satisfy the final signature, or call escalate_to_architect.",
            t.contract_mutations, max_mutations
        )));
    }
    Ok(())
}

fn now_ts() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Ping-pong detector: baca history mutasi dari audit dalam jendela waktu.
pub fn recent_contract_mutations(
    conn: &Connection,
    ws: &str,
    window_ms: i64,
    now: i64,
) -> Result<Vec<MutationEvent>, TicketError> {
    let mut stmt = conn
        .prepare(
            "SELECT target_id, metadata_json, created_at FROM audit_log
             WHERE workspace_id = ?1 AND action = 'ticket.contract_changed'
               AND created_at > ?2
             ORDER BY created_at DESC LIMIT 200",
        )
        .map_err(db_err)?;
    let rows = stmt
        .query_map(params![ws, now - window_ms], |r| {
            Ok((
                r.get::<_, Option<String>>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
            ))
        })
        .map_err(db_err)?;
    let mut events = Vec::new();
    for row in rows {
        let (target_id, meta, at): (Option<String>, String, i64) = row.map_err(db_err)?;
        let v: serde_json::Value = serde_json::from_str(&meta).unwrap_or(serde_json::json!({}));
        let triggered_by = v
            .get("triggered_by")
            .and_then(|x| x.as_str())
            .map(String::from);
        if let Some(tid) = target_id {
            events.push(MutationEvent {
                ticket_id: tid,
                triggered_by,
                at_ms: at,
            });
        }
    }
    Ok(events)
}

/// Ping-pong: bekukan kedua tiket + eskalasi notice.
pub fn freeze_ping_pong(
    conn: &Connection,
    ws: &str,
    a: &str,
    b: &str,
    now: i64,
) -> Result<(), TicketError> {
    for t in [a, b] {
        conn.execute(
            "UPDATE tickets SET plan_frozen = 1,
                 plan_frozen_reason = 'ping_pong_conflict', updated_at = ?1
             WHERE workspace_id = ?2 AND id = ?3",
            params![now, ws, t],
        )
        .map_err(|e| from_db(db_err(e)))?;
        insert_notice(
            conn,
            ws,
            t,
            if t == a { b } else { a },
            "",
            NoticeKind::ConflictEscalation.as_str(),
            &format!(
                "ping-pong terdeteksi antara {a} dan {b}: keduanya dibekukan; eskalasi ke planner/tiket induk"
            ),
            now,
        )?;
    }
    audit(
        conn,
        "system",
        None,
        "ticket.ping_pong_frozen",
        Some(ws),
        Some("ticket"),
        Some(a),
        &serde_json::json!({ "pair": [a, b] }).to_string(),
        now,
    )?;
    Ok(())
}

/// Stale check commit (D24): bandingkan base_versions agen vs kontrak aktual.
pub fn commit_stale_check(
    conn: &Connection,
    ws: &str,
    ticket_id: &str,
    base_versions: &[(String, i64)],
) -> Result<Vec<serde_json::Value>, TicketError> {
    let current = current_contract_versions_for_refs(conn, ws, ticket_id)?;
    let mut claimed = mcp_studio_core::tickets::HashMapLike::new();
    for (tid, ver) in base_versions {
        claimed.insert(tid, *ver as u32);
    }
    let stale = stale_refs(&claimed, &current);
    Ok(stale.iter().map(|s| s.to_json()).collect())
}

// ---------------------------------------------------------------- tool_calls (T-1.2/T-1.4)

pub fn insert_tool_call(conn: &Connection, call: &ToolCall) -> Result<(), TicketError> {
    conn.execute(
        "INSERT INTO tool_calls (id, workspace_id, ticket_id, agent_id, tool_name, state,
             idempotency_key, deadline_at, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            call.id,
            call.workspace_id,
            call.ticket_id,
            call.agent_id,
            call.tool_name,
            call.state,
            call.idempotency_key,
            call.deadline_at,
            call.created_at
        ],
    )
    .map_err(|e| match e {
        rusqlite::Error::SqliteFailure(ef, _) => match ef.code {
            rusqlite::ErrorCode::ConstraintViolation => {
                TicketError::Duplicate("idempotency_key sudah dipakai".into())
            }
            _ => from_db(db_err(e)),
        },
        _ => from_db(db_err(e)),
    })?;
    Ok(())
}

pub fn find_by_idempotency(
    conn: &Connection,
    ws: &str,
    key: &str,
) -> Result<Option<ToolCall>, TicketError> {
    conn.query_row(
        "SELECT id, workspace_id, ticket_id, agent_id, tool_name, state, idempotency_key,
                deadline_at, created_at, started_at, finished_at, error_code
         FROM tool_calls WHERE workspace_id = ?1 AND idempotency_key = ?2",
        params![ws, key],
        row_to_tool_call,
    )
    .optional()
    .map_err(|e| from_db(db_err(e)))
}

pub fn mark_tool_call(
    conn: &Connection,
    call_id: &str,
    state: &str,
    error_code: Option<&str>,
    now: i64,
) -> Result<(), TicketError> {
    conn.execute(
        "UPDATE tool_calls SET state = ?1, error_code = ?2,
             started_at = CASE WHEN ?1 = 'running' THEN ?3 ELSE started_at END,
             finished_at = CASE WHEN ?1 IN ('succeeded','failed','timed_out','cancelled','expired') THEN ?3 ELSE finished_at END
         WHERE id = ?4",
        params![state, error_code, now, call_id],
    )
    .map_err(|e| from_db(db_err(e)))?;
    Ok(())
}

fn row_to_tool_call(row: &rusqlite::Row) -> rusqlite::Result<ToolCall> {
    Ok(ToolCall {
        id: row.get(0)?,
        workspace_id: row.get(1)?,
        ticket_id: row.get(2)?,
        agent_id: row.get(3)?,
        tool_name: row.get(4)?,
        state: row.get(5)?,
        idempotency_key: row.get(6)?,
        deadline_at: row.get(7)?,
        created_at: row.get(8)?,
        started_at: row.get(9)?,
        finished_at: row.get(10)?,
        error_code: row.get(11)?,
    })
}

// ---------------------------------------------------------------- audit

#[allow(clippy::too_many_arguments)]
pub fn audit(
    conn: &Connection,
    actor_type: &str,
    actor_id: Option<&str>,
    action: &str,
    workspace_id: Option<&str>,
    target_type: Option<&str>,
    target_id: Option<&str>,
    metadata_json: &str,
    now: i64,
) -> Result<(), DbError> {
    let id = new_id("a");
    conn.execute(
        "INSERT INTO audit_log (id, actor_type, actor_id, action, workspace_id, target_type, target_id, ip, metadata_json, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL, ?8, ?9)",
        params![id, actor_type, actor_id, action, workspace_id, target_type, target_id, metadata_json, now],
    )
    .map(|_| ())
    // Audit trail append-only (T10): kegagalan tulis TIDAK boleh ditelan —
    // caller menyebarluaskan sebagai bagian dari operasi yang sedang berjalan.
    .map_err(|e| crate::db::map_sql_err(e, "audit_log"))
}

// ---------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{Db, migrate};
    use mcp_studio_core::tickets::plan_propagation;
    use std::sync::Arc;
    use std::sync::Mutex;

    fn setup() -> (String, Arc<Mutex<Db>>, i64) {
        let dir = std::env::temp_dir().join(format!(
            "mcp-studio-tk-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("t.db");
        let db = Db::open(&db_path).unwrap();
        migrate(&db, &db_path, &dir.join("backups"), 1_796_342_400_000).unwrap();
        (
            dir.to_string_lossy().into_owned(),
            Arc::new(Mutex::new(db)),
            1_796_342_400_000,
        )
    }

    fn with_conn<F, T>(db: &Mutex<Db>, f: F) -> T
    where
        F: FnOnce(&Connection) -> T,
    {
        let guard = db.lock().unwrap();
        f(guard.conn())
    }

    #[test]
    fn klaim_atomik_dua_koneksi_satu_pemenang() {
        let (_dir, db, now) = setup();
        let t = with_conn(&db, |c| {
            create_ticket(c, DEFAULT_WORKSPACE, "T1", "", "[]", None, now)
        })
        .unwrap();

        // Dua koneksi berbeda ke DB yang sama (dua agen).
        let dir_path = std::path::PathBuf::from(&_dir);
        let db2 = Db::open(&dir_path.join("t.db")).unwrap();
        let g1 = db.lock().unwrap();
        let claimed1 =
            try_claim(g1.conn(), DEFAULT_WORKSPACE, &t.id, "agent-A", now, 30_000).unwrap();
        assert!(claimed1.is_some(), "klaim pertama menang");
        drop(g1);
        let claimed2 = try_claim(
            db2.conn(),
            DEFAULT_WORKSPACE,
            &t.id,
            "agent-B",
            now + 1,
            30_000,
        )
        .unwrap();
        assert!(
            claimed2.is_none(),
            "klaim ganda ditolak (kalah, bukan sukses palsu)"
        );

        // state final: claimed oleh agent-A
        let final_t = with_conn(&db, |c| get_ticket(c, DEFAULT_WORKSPACE, &t.id).unwrap()).unwrap();
        assert_eq!(final_t.state, "claimed");
        assert_eq!(final_t.owner_agent.as_deref(), Some("agent-A"));
        std::fs::remove_dir_all(&dir_path).ok();
    }

    #[test]
    fn dependency_belum_done_memblokir_klaim() {
        let (_dir, db, now) = setup();
        let a = with_conn(&db, |c| {
            create_ticket(c, DEFAULT_WORKSPACE, "A", "", "[]", None, now)
        })
        .unwrap();
        let b = with_conn(&db, |c| {
            create_ticket(c, DEFAULT_WORKSPACE, "B", "", "[]", None, now)
        })
        .unwrap();
        with_conn(&db, |c| add_dependency(c, DEFAULT_WORKSPACE, &b.id, &a.id)).unwrap();

        let claimed = with_conn(&db, |c| {
            try_claim(c, DEFAULT_WORKSPACE, &b.id, "agent-1", now, 30_000)
        });
        let err = claimed.unwrap_err();
        assert!(matches!(err, TicketError::ClaimBlocked { .. }));

        // setelah A done → B bisa diklaim
        with_conn(&db, |c| {
            transition(
                c,
                DEFAULT_WORKSPACE,
                &a.id,
                TicketState::Claimed,
                Actor::Agent,
                Some("x"),
                "",
                now,
            )
            .unwrap();
            transition(
                c,
                DEFAULT_WORKSPACE,
                &a.id,
                TicketState::InProgress,
                Actor::Agent,
                Some("x"),
                "",
                now,
            )
            .unwrap();
            transition(
                c,
                DEFAULT_WORKSPACE,
                &a.id,
                TicketState::Review,
                Actor::Agent,
                Some("x"),
                "",
                now,
            )
            .unwrap();
            transition(
                c,
                DEFAULT_WORKSPACE,
                &a.id,
                TicketState::Done,
                Actor::Agent,
                Some("x"),
                "",
                now,
            )
        })
        .unwrap();
        let claimed = with_conn(&db, |c| {
            try_claim(c, DEFAULT_WORKSPACE, &b.id, "agent-1", now + 1, 30_000)
        })
        .unwrap();
        assert!(claimed.is_some());
    }

    #[test]
    fn dependency_siklus_ditolak() {
        let (_dir, db, now) = setup();
        let a = with_conn(&db, |c| {
            create_ticket(c, DEFAULT_WORKSPACE, "A", "", "[]", None, now)
        })
        .unwrap();
        let b = with_conn(&db, |c| {
            create_ticket(c, DEFAULT_WORKSPACE, "B", "", "[]", None, now)
        })
        .unwrap();
        with_conn(&db, |c| add_dependency(c, DEFAULT_WORKSPACE, &a.id, &b.id)).unwrap();
        let err =
            with_conn(&db, |c| add_dependency(c, DEFAULT_WORKSPACE, &b.id, &a.id)).unwrap_err();
        assert!(matches!(err, TicketError::Duplicate(m) if m.contains("siklus")));
    }

    #[test]
    fn transisi_invalid_ditolak_dan_teraudit() {
        let (_dir, db, now) = setup();
        let t = with_conn(&db, |c| {
            create_ticket(c, DEFAULT_WORKSPACE, "T", "", "[]", None, now)
        })
        .unwrap();
        // open → done langsung: tidak valid
        let err = with_conn(&db, |c| {
            transition(
                c,
                DEFAULT_WORKSPACE,
                &t.id,
                TicketState::Done,
                Actor::Agent,
                Some("x"),
                "",
                now,
            )
        })
        .unwrap_err();
        assert!(matches!(err, TicketError::InvalidTransition { .. }));
        // open → cancelled valid
        with_conn(&db, |c| {
            transition(
                c,
                DEFAULT_WORKSPACE,
                &t.id,
                TicketState::Cancelled,
                Actor::Agent,
                Some("x"),
                "tidak jadi",
                now,
            )
        })
        .unwrap();
        let hist = with_conn(&db, |c| {
            c.query_row(
                "SELECT COUNT(*) FROM audit_log WHERE action = 'ticket.transition' AND target_id = ?1",
                params![t.id],
                |r| r.get::<_, i64>(0),
            )
        })
        .unwrap();
        assert_eq!(hist, 1);
    }

    #[test]
    fn propagasi_kontrak_notice_dan_unfinished() {
        let (_dir, db, now) = setup();
        let a = with_conn(&db, |c| {
            create_ticket(c, DEFAULT_WORKSPACE, "A", "", "[]", None, now)
        })
        .unwrap();
        let b = with_conn(&db, |c| {
            create_ticket(c, DEFAULT_WORKSPACE, "B", "", "[]", None, now)
        })
        .unwrap();

        // B mereferensikan kontrak foo() dari A
        with_conn(&db, |c| {
            upsert_contract(
                c,
                DEFAULT_WORKSPACE,
                &a.id,
                "foo",
                "function",
                r#"{"return":"string"}"#,
                now,
            )
        })
        .unwrap();
        with_conn(&db, |c| {
            add_ref(c, DEFAULT_WORKSPACE, &b.id, &a.id, "foo", "", now)
        })
        .unwrap();

        // A berubah menjadi in_progress lalu ubah kontrak foo → v2
        with_conn(&db, |c| {
            transition(
                c,
                DEFAULT_WORKSPACE,
                &a.id,
                TicketState::Claimed,
                Actor::Agent,
                Some("planner"),
                "",
                now,
            )
            .unwrap();
            transition(
                c,
                DEFAULT_WORKSPACE,
                &a.id,
                TicketState::InProgress,
                Actor::Agent,
                Some("planner"),
                "",
                now,
            )
        })
        .unwrap();

        // Agen A sadar di tengah kerja: plan berubah → kontrak v2 / plan v3 (D23)
        with_conn(&db, |c| {
            upsert_contract(
                c,
                DEFAULT_WORKSPACE,
                &a.id,
                "foo",
                "function",
                r#"{"return":"struct"}"#,
                now + 1,
            )
            .unwrap();
        });
        let plan_v = with_conn(&db, |c| {
            get_ticket(c, DEFAULT_WORKSPACE, &a.id)
                .unwrap()
                .unwrap()
                .plan_version
        });
        assert_eq!(plan_v, 3);

        // Propagasi: A plan v3, B sedang dikerjakan (baseline ref = plan v2) → notice
        let actions = with_conn(&db, |c| {
            let refs = refs_to(c, DEFAULT_WORKSPACE, &a.id).unwrap();
            let readers = readers_of(c, DEFAULT_WORKSPACE, &a.id).unwrap();
            plan_propagation(&a.id, "foo", plan_v as u32, &refs, &readers)
        });
        assert_eq!(actions.len(), 1);
        with_conn(&db, |c| {
            apply_propagation(
                c,
                DEFAULT_WORKSPACE,
                &a.id,
                "foo",
                plan_v,
                &actions,
                now + 1,
            )
        })
        .unwrap();

        let notices = with_conn(&db, |c| {
            pending_notices(c, DEFAULT_WORKSPACE, std::slice::from_ref(&b.id))
        })
        .unwrap();
        assert_eq!(notices.len(), 1);
        assert_eq!(notices[0].kind, "plan_changed");

        // B membaca ulang plan A → ack + baseline naik
        let acked = with_conn(&db, |c| {
            ack_by_reading(c, DEFAULT_WORKSPACE, &b.id, &a.id, now + 2)
        })
        .unwrap();
        assert_eq!(acked, 1);
        let remaining = with_conn(&db, |c| {
            pending_notices(c, DEFAULT_WORKSPACE, std::slice::from_ref(&b.id))
        })
        .unwrap();
        assert!(remaining.is_empty());
    }

    #[test]
    fn tiket_done_yang_direferensikan_menjadi_unfinished() {
        let (_dir, db, now) = setup();
        let a = with_conn(&db, |c| {
            create_ticket(c, DEFAULT_WORKSPACE, "A", "", "[]", None, now)
        })
        .unwrap();
        let b = with_conn(&db, |c| {
            create_ticket(c, DEFAULT_WORKSPACE, "B", "", "[]", None, now)
        })
        .unwrap();

        with_conn(&db, |c| {
            upsert_contract(c, DEFAULT_WORKSPACE, &a.id, "foo", "function", "{}", now)
        })
        .unwrap();
        with_conn(&db, |c| {
            add_ref(c, DEFAULT_WORKSPACE, &b.id, &a.id, "foo", "", now)
        })
        .unwrap();

        // B selesai (done) sebelum A mengubah kontrak
        with_conn(&db, |c| {
            transition(
                c,
                DEFAULT_WORKSPACE,
                &b.id,
                TicketState::Claimed,
                Actor::Agent,
                Some("x"),
                "",
                now,
            )
            .unwrap();
            transition(
                c,
                DEFAULT_WORKSPACE,
                &b.id,
                TicketState::InProgress,
                Actor::Agent,
                Some("x"),
                "",
                now,
            )
            .unwrap();
            transition(
                c,
                DEFAULT_WORKSPACE,
                &b.id,
                TicketState::Review,
                Actor::Agent,
                Some("x"),
                "",
                now,
            )
            .unwrap();
            transition(
                c,
                DEFAULT_WORKSPACE,
                &b.id,
                TicketState::Done,
                Actor::Agent,
                Some("x"),
                "",
                now,
            )
        })
        .unwrap();

        // A mengubah kontrak foo → kontrak v2 / plan v3 (explicit propose, D23)
        with_conn(&db, |c| {
            upsert_contract(
                c,
                DEFAULT_WORKSPACE,
                &a.id,
                "foo",
                "function",
                r#"{"return":"struct"}"#,
                now,
            )
        })
        .unwrap();
        let plan_v = with_conn(&db, |c| {
            get_ticket(c, DEFAULT_WORKSPACE, &a.id)
                .unwrap()
                .unwrap()
                .plan_version
        });
        let actions = with_conn(&db, |c| {
            let refs = refs_to(c, DEFAULT_WORKSPACE, &a.id).unwrap();
            let readers = readers_of(c, DEFAULT_WORKSPACE, &a.id).unwrap();
            plan_propagation(&a.id, "foo", plan_v as u32, &refs, &readers)
        });
        assert!(
            actions
                .iter()
                .any(|a| matches!(a, PropagationAction::MarkUnfinished { .. }))
        );
        with_conn(&db, |c| {
            apply_propagation(
                c,
                DEFAULT_WORKSPACE,
                &a.id,
                "foo",
                plan_v,
                &actions,
                now + 1,
            )
        })
        .unwrap();

        let b_state = with_conn(&db, |c| get_ticket(c, DEFAULT_WORKSPACE, &b.id).unwrap()).unwrap();
        assert_eq!(b_state.state, "unfinished");
    }

    #[test]
    fn budget_kontrak_habis_frozen_dan_escalate() {
        let (_dir, db, now) = setup();
        let t = with_conn(&db, |c| {
            create_ticket(c, DEFAULT_WORKSPACE, "T", "", "[]", None, now)
        })
        .unwrap();

        for i in 0..2 {
            with_conn(&db, |c| {
                check_contract_budget(c, DEFAULT_WORKSPACE, &t.id, 2)
            })
            .expect("budget tersedia");
            with_conn(&db, |c| {
                upsert_contract(
                    c,
                    DEFAULT_WORKSPACE,
                    &t.id,
                    &format!("fn{i}"),
                    "function",
                    "{}",
                    now + i,
                )
            })
            .unwrap();
        }

        // budget habis → frozen
        let err = with_conn(&db, |c| {
            check_contract_budget(c, DEFAULT_WORKSPACE, &t.id, 2)
        })
        .unwrap_err();
        assert!(matches!(err, TicketError::Frozen(m) if m.contains("ERR_CONTRACT_FROZEN")));
        let t2 = with_conn(&db, |c| get_ticket(c, DEFAULT_WORKSPACE, &t.id).unwrap()).unwrap();
        assert!(t2.plan_frozen);
    }

    #[test]
    fn commit_stale_check_menolak_versi_basi() {
        let (_dir, db, now) = setup();
        let a = with_conn(&db, |c| {
            create_ticket(c, DEFAULT_WORKSPACE, "A", "", "[]", None, now)
        })
        .unwrap();
        let b = with_conn(&db, |c| {
            create_ticket(c, DEFAULT_WORKSPACE, "B", "", "[]", None, now)
        })
        .unwrap();

        with_conn(&db, |c| {
            upsert_contract(c, DEFAULT_WORKSPACE, &a.id, "foo", "function", "{}", now)
        })
        .unwrap();
        with_conn(&db, |c| {
            add_ref(c, DEFAULT_WORKSPACE, &b.id, &a.id, "foo", "", now)
        })
        .unwrap();

        // B commit dengan base A v1 — cocok → tidak stale
        let stale = with_conn(&db, |c| {
            commit_stale_check(c, DEFAULT_WORKSPACE, &b.id, &[(a.id.clone(), 1)])
        })
        .unwrap();
        assert!(stale.is_empty());

        // A naik ke v2; B masih klaim v1 → stale
        with_conn(&db, |c| {
            upsert_contract(
                c,
                DEFAULT_WORKSPACE,
                &a.id,
                "foo",
                "function",
                r#"{"return":"struct"}"#,
                now + 1,
            )
        })
        .unwrap();
        let stale = with_conn(&db, |c| {
            commit_stale_check(c, DEFAULT_WORKSPACE, &b.id, &[(a.id.clone(), 1)])
        })
        .unwrap();
        assert_eq!(stale.len(), 1);
        assert_eq!(stale[0]["current_version"], 2);
    }

    #[test]
    fn ping_pong_dua_tiket_dibekukan() {
        let (_dir, db, now) = setup();
        let a = with_conn(&db, |c| {
            create_ticket(c, DEFAULT_WORKSPACE, "A", "", "[]", None, now)
        })
        .unwrap();
        let b = with_conn(&db, |c| {
            create_ticket(c, DEFAULT_WORKSPACE, "B", "", "[]", None, now)
        })
        .unwrap();

        // 4 mutasi bergantian dalam window (audit)
        for i in 0..4 {
            let (target, trigger) = if i % 2 == 0 {
                (&a.id, &b.id)
            } else {
                (&b.id, &a.id)
            };
            with_conn(&db, |c| {
                audit(
                    c,
                    "system",
                    None,
                    "ticket.contract_changed",
                    Some(DEFAULT_WORKSPACE),
                    Some("ticket"),
                    Some(target),
                    &serde_json::json!({ "triggered_by": trigger }).to_string(),
                    now + i,
                )
            })
            .unwrap();
        }
        let events = with_conn(&db, |c| {
            recent_contract_mutations(c, DEFAULT_WORKSPACE, 10_000, now + 4)
        })
        .unwrap();
        let pair = mcp_studio_core::tickets::detect_ping_pong(&events, 10_000, 3);
        let mut expect = [a.id.clone(), b.id.clone()];
        expect.sort();
        let mut got = pair.expect("ping-pong harus terdeteksi");
        got.0 = got.0.clone();
        let mut gotv = [got.0, got.1];
        gotv.sort();
        assert_eq!(gotv, expect);

        with_conn(&db, |c| {
            freeze_ping_pong(c, DEFAULT_WORKSPACE, &a.id, &b.id, now + 5)
        })
        .unwrap();
        let ta = with_conn(&db, |c| get_ticket(c, DEFAULT_WORKSPACE, &a.id).unwrap()).unwrap();
        let tb = with_conn(&db, |c| get_ticket(c, DEFAULT_WORKSPACE, &b.id).unwrap()).unwrap();
        assert!(ta.plan_frozen && tb.plan_frozen);
    }

    #[test]
    fn ping_pong_terdeteksi_dari_jalur_produksi_commit_contract_change() {
        let (_dir, db, now) = setup();
        let a = with_conn(&db, |c| {
            create_ticket(c, DEFAULT_WORKSPACE, "A", "", "[]", None, now)
        })
        .unwrap();
        let b = with_conn(&db, |c| {
            create_ticket(c, DEFAULT_WORKSPACE, "B", "", "[]", None, now)
        })
        .unwrap();

        // 5 mutasi bergantian A,B,A,B,A lewat jalur produksi (bukan audit buatan).
        let order = [&a.id, &b.id, &a.id, &b.id, &a.id];
        for (i, tid) in order.iter().enumerate() {
            let write = ContractWrite {
                symbol: "s",
                kind: "function",
                signature_json: "{}",
                public_hash: "",
            };
            with_conn(&db, |c| {
                commit_contract_change(c, DEFAULT_WORKSPACE, tid, &write, now + i as i64)
            })
            .unwrap();
        }

        let events = with_conn(&db, |c| {
            recent_contract_mutations(c, DEFAULT_WORKSPACE, 10_000, now + 5)
        })
        .unwrap();
        assert!(
            events.iter().any(|e| e.triggered_by.is_some()),
            "triggered_by harus tercatat dari jalur produksi: {events:?}"
        );
        let pair = mcp_studio_core::tickets::detect_ping_pong(&events, 10_000, 3);
        assert!(
            pair.is_some(),
            "ping-pong harus terdeteksi dari jalur produksi"
        );
    }

    #[test]
    fn janitor_melepas_klaim_expired() {
        let (_dir, db, now) = setup();
        let t = with_conn(&db, |c| {
            create_ticket(c, DEFAULT_WORKSPACE, "T", "", "[]", None, now)
        })
        .unwrap();
        with_conn(&db, |c| {
            try_claim(c, DEFAULT_WORKSPACE, &t.id, "agent-1", now, 100)
        })
        .unwrap();

        let (released, _deleted) = with_conn(&db, |c| janitor_run(c, now + 200)).unwrap();
        assert_eq!(released, 1);
        let t2 = with_conn(&db, |c| get_ticket(c, DEFAULT_WORKSPACE, &t.id).unwrap()).unwrap();
        assert_eq!(t2.state, "open");
        assert!(t2.owner_agent.is_none());
    }

    #[test]
    fn idempotency_key_unik() {
        let (_dir, db, now) = setup();
        let call = ToolCall {
            id: new_id("c"),
            workspace_id: DEFAULT_WORKSPACE.into(),
            ticket_id: None,
            agent_id: Some("agent-1".into()),
            tool_name: "ticket.list".into(),
            state: "queued".into(),
            idempotency_key: Some("key-1".into()),
            deadline_at: Some(now + 60_000),
            created_at: now,
            started_at: None,
            finished_at: None,
            error_code: None,
        };
        with_conn(&db, |c| insert_tool_call(c, &call)).unwrap();
        let err = with_conn(&db, |c| insert_tool_call(c, &call)).unwrap_err();
        assert!(matches!(err, TicketError::Duplicate(_)));
        let found = with_conn(&db, |c| {
            find_by_idempotency(c, DEFAULT_WORKSPACE, "key-1").unwrap()
        })
        .unwrap();
        assert_eq!(found.id, call.id);
        with_conn(&db, |c| {
            mark_tool_call(c, &call.id, "running", None, now + 1)
        })
        .unwrap();
        with_conn(&db, |c| {
            mark_tool_call(c, &call.id, "succeeded", None, now + 2)
        })
        .unwrap();
        let done = with_conn(&db, |c| {
            find_by_idempotency(c, DEFAULT_WORKSPACE, "key-1").unwrap()
        })
        .unwrap();
        assert_eq!(done.state, "succeeded");
    }

    #[test]
    fn lintas_workspace_ditolak_fk() {
        let (_dir, db, now) = setup();
        let t = with_conn(&db, |c| {
            create_ticket(c, DEFAULT_WORKSPACE, "T", "", "[]", None, now)
        })
        .unwrap();
        // buat workspace kedua langsung via SQL
        with_conn(&db, |c| {
            c.execute(
                "INSERT INTO workspaces (id, slug, title, project_dir, mcp_name, mcp_version, auth_mode, created_at, updated_at)
                 VALUES ('ws-x', 'x', 'X', '', 'm', '0', 'none', ?1, ?1)",
                params![now],
            )
        })
        .unwrap();
        // dependency lintas workspace ditolak FK
        let err = with_conn(&db, |c| {
            c.execute(
                "INSERT INTO ticket_dependencies (workspace_id, ticket_id, depends_on_id)
                 VALUES ('ws-x', 't-lain', ?1)",
                params![t.id],
            )
        })
        .unwrap_err();
        // FK komposit menuntut tiket di ws-x; gagal → constraint
        assert!(matches!(err, rusqlite::Error::SqliteFailure(..)));
    }

    #[test]
    fn semantic_gate_public_hash_menjaga_versi_saat_refactor_internal() {
        let (_dir, db, now) = setup();
        let t = with_conn(&db, |c| {
            create_ticket(c, DEFAULT_WORKSPACE, "T", "", "[]", None, now)
        })
        .unwrap();

        let v1 = with_conn(&db, |c| {
            upsert_contract_hashed(
                c,
                DEFAULT_WORKSPACE,
                &t.id,
                &ContractWrite {
                    symbol: "add",
                    kind: "function",
                    signature_json: "{}",
                    public_hash: "HASH_A",
                },
                now,
            )
        })
        .unwrap();
        assert_eq!(v1.version, 1);
        assert_eq!(v1.public_hash, "HASH_A");

        // hash sama → gate mendeteksi tidak berubah; hash beda → berubah.
        assert!(
            with_conn(&db, |c| {
                contract_hash_unchanged(c, DEFAULT_WORKSPACE, &t.id, "add", "HASH_A")
            })
            .unwrap()
        );
        assert!(
            !with_conn(&db, |c| {
                contract_hash_unchanged(c, DEFAULT_WORKSPACE, &t.id, "add", "HASH_B")
            })
            .unwrap()
        );

        let v2 = with_conn(&db, |c| {
            upsert_contract_hashed(
                c,
                DEFAULT_WORKSPACE,
                &t.id,
                &ContractWrite {
                    symbol: "add",
                    kind: "function",
                    signature_json: "{}",
                    public_hash: "HASH_B",
                },
                now + 1,
            )
        })
        .unwrap();
        assert_eq!(v2.version, 2);
        assert_eq!(v2.public_hash, "HASH_B");

        // Upsert tanpa hash (plan tanpa sumber) mereset gate → maujud kembali bump.
        let v3 = with_conn(&db, |c| {
            upsert_contract(
                c,
                DEFAULT_WORKSPACE,
                &t.id,
                "add",
                "function",
                "{}",
                now + 2,
            )
        })
        .unwrap();
        assert_eq!(v3.version, 3);
        assert_eq!(v3.public_hash, "");
        assert!(
            !with_conn(&db, |c| {
                contract_hash_unchanged(c, DEFAULT_WORKSPACE, &t.id, "add", "HASH_B")
            })
            .unwrap()
        );
    }

    #[test]
    fn upsert_kontrak_atomik_rollback_saat_audit_gagal() {
        let (_dir, db, now) = setup();
        let t = with_conn(&db, |c| {
            create_ticket(c, DEFAULT_WORKSPACE, "T", "", "[]", None, now)
        })
        .unwrap();

        // Rusak `audit_log` agar tulis audit gagal di tengah transaksi.
        with_conn(&db, |c| c.execute_batch("DROP TABLE audit_log;")).unwrap();

        let err = with_conn(&db, |c| {
            upsert_contract(c, DEFAULT_WORKSPACE, &t.id, "add", "function", "{}", now)
        })
        .unwrap_err();
        assert!(matches!(&err, TicketError::Db(_)), "harus error DB: {err}");

        // Rollback: kontrak tidak tersimpan, versi/mutasi tidak berubah.
        assert!(
            with_conn(&db, |c| get_contract(c, DEFAULT_WORKSPACE, &t.id, "add"))
                .unwrap()
                .is_none()
        );
        let tk = with_conn(&db, |c| get_ticket(c, DEFAULT_WORKSPACE, &t.id))
            .unwrap()
            .unwrap();
        assert_eq!(tk.plan_version, 1, "plan_version tidak naik");
        assert_eq!(tk.contract_mutations, 0, "mutasi tidak tercatat");
    }

    #[test]
    fn commit_contract_change_satu_transaksi_dan_propagasi() {
        let (_dir, db, now) = setup();
        let a = with_conn(&db, |c| {
            create_ticket(c, DEFAULT_WORKSPACE, "A", "", "[]", None, now)
        })
        .unwrap();
        let b = with_conn(&db, |c| {
            create_ticket(c, DEFAULT_WORKSPACE, "B", "", "[]", None, now)
        })
        .unwrap();

        // B mereferensikan foo() milik A.
        with_conn(&db, |c| {
            upsert_contract(c, DEFAULT_WORKSPACE, &a.id, "foo", "function", "{}", now)
        })
        .unwrap();
        with_conn(&db, |c| {
            add_ref(c, DEFAULT_WORKSPACE, &b.id, &a.id, "foo", "", now)
        })
        .unwrap();

        let write = ContractWrite {
            symbol: "foo",
            kind: "function",
            signature_json: r#"{"return":"i64"}"#,
            public_hash: "",
        };
        let (contract, notified) = with_conn(&db, |c| {
            commit_contract_change(c, DEFAULT_WORKSPACE, &a.id, &write, now + 1)
        })
        .unwrap();
        assert_eq!(contract.version, 2, "versi kontrak naik");
        assert!(notified >= 1, "pemakai B dinotice");

        let notices = with_conn(&db, |c| {
            pending_notices(c, DEFAULT_WORKSPACE, std::slice::from_ref(&b.id))
        })
        .unwrap();
        assert_eq!(notices.len(), 1);
        assert_eq!(notices[0].kind, "plan_changed");
    }

    #[test]
    fn commit_contract_change_rollback_atomik_saat_audit_gagal() {
        let (_dir, db, now) = setup();
        let a = with_conn(&db, |c| {
            create_ticket(c, DEFAULT_WORKSPACE, "A", "", "[]", None, now)
        })
        .unwrap();

        // Rusak audit_log agar tulis audit gagal di tengah transaksi gabungan.
        with_conn(&db, |c| c.execute_batch("DROP TABLE audit_log;")).unwrap();

        let write = ContractWrite {
            symbol: "foo",
            kind: "function",
            signature_json: "{}",
            public_hash: "",
        };
        let err = with_conn(&db, |c| {
            commit_contract_change(c, DEFAULT_WORKSPACE, &a.id, &write, now)
        })
        .unwrap_err();
        assert!(matches!(err, TicketError::Db(_)), "harus error DB: {err}");

        // Rollback: kontrak tidak tersimpan, versi/mutasi tidak berubah.
        assert!(
            with_conn(&db, |c| get_contract(c, DEFAULT_WORKSPACE, &a.id, "foo"))
                .unwrap()
                .is_none()
        );
        let tk = with_conn(&db, |c| get_ticket(c, DEFAULT_WORKSPACE, &a.id))
            .unwrap()
            .unwrap();
        assert_eq!(tk.plan_version, 1);
        assert_eq!(tk.contract_mutations, 0);
    }
}
