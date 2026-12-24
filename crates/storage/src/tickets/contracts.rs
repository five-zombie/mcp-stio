//! Ticket dependencies, manifest locks, symbol contracts, references,
//! propagation (`D23`), and anti-livelock guards (`D24`).

use super::*;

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
    // Cycle check: DFS from depends_on_id; reaching ticket_id means a cycle.
    if has_path(conn, ws, depends_on_id, ticket_id)? {
        return Err(TicketError::Duplicate("dependency cycle detected".into()));
    }
    conn.execute(
        "INSERT INTO ticket_dependencies (workspace_id, ticket_id, depends_on_id)
         VALUES (?1, ?2, ?3)",
        params![ws, ticket_id, depends_on_id],
    )
    .map_err(|e| match e {
        rusqlite::Error::SqliteFailure(ef, _) => match ef.code {
            rusqlite::ErrorCode::ConstraintViolation => {
                TicketError::Duplicate("duplicate or cross-workspace dependency".into())
            }
            _ => from_db(db_err(e)),
        },
        _ => from_db(db_err(e)),
    })?;
    Ok(())
}

/// DFS: is there a dependency path from `from` to `target`.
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

/// Strictly parse `files_json` into manifest `FileTarget` entries without swallowing errors.
pub fn parse_ticket_files_strict(files_json: &str) -> Result<Vec<FileTarget>, TicketError> {
    serde_json::from_str::<Vec<FileTarget>>(files_json)
        .map_err(|e| TicketError::Db(DbError::Sql(format!("corrupt files_json: {e}"))))
}

pub fn parse_ticket_files(files_json: &str) -> Vec<FileTarget> {
    match parse_ticket_files_strict(files_json) {
        Ok(list) => list,
        Err(e) => {
            eprintln!(
                "{}",
                serde_json::json!({
                    "level": "warn",
                    "msg": "corrupt ticket files_json; returning empty list",
                    "error": e.to_string(),
                })
            );
            Vec::new()
        }
    }
}

/// Eagerly acquire `ticket_locks` for every entry in `files_json` inside an active transaction.
pub fn acquire_manifest_locks(
    conn: &Connection,
    ws: &str,
    ticket_id: &str,
    files_json: &str,
) -> Result<(), TicketError> {
    for target in parse_ticket_files_strict(files_json)? {
        let sym = target.symbol.as_deref().unwrap_or("");
        add_lock(conn, ws, ticket_id, &target.path, sym)?;
    }
    Ok(())
}

pub fn add_lock(
    conn: &Connection,
    ws: &str,
    ticket_id: &str,
    path: &str,
    symbol: &str,
) -> Result<(), TicketError> {
    // Reject mixed whole-file vs symbol-level conflicts across different tickets:
    // - Whole-file lock (`symbol == ""`) conflicts with ANY existing lock on `path` by another ticket.
    // - Symbol lock (`symbol != ""`) conflicts with a whole-file lock (`""`) or the same `symbol` by another ticket.
    let conflict_holder: Option<(String, String)> = if symbol.is_empty() {
        conn.query_row(
            "SELECT ticket_id, symbol FROM ticket_locks
             WHERE workspace_id = ?1 AND path = ?2 AND ticket_id != ?3
             LIMIT 1",
            params![ws, path, ticket_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(|e| from_db(db_err(e)))?
    } else {
        conn.query_row(
            "SELECT ticket_id, symbol FROM ticket_locks
             WHERE workspace_id = ?1 AND path = ?2 AND symbol IN ('', ?3) AND ticket_id != ?4
             LIMIT 1",
            params![ws, path, symbol, ticket_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(|e| from_db(db_err(e)))?
    };

    if let Some((holder_tid, holder_sym)) = conflict_holder {
        let label = if holder_sym.is_empty() {
            path.to_string()
        } else {
            format!("{path}#{holder_sym}")
        };
        return Err(TicketError::Duplicate(format!(
            "lock '{label}' is already held by ticket '{holder_tid}'"
        )));
    }

    conn.execute(
        "INSERT OR IGNORE INTO ticket_locks (workspace_id, ticket_id, path, symbol) VALUES (?1, ?2, ?3, ?4)",
        params![ws, ticket_id, path, symbol],
    )
    .map_err(|e| match e {
        rusqlite::Error::SqliteFailure(ef, _) => match ef.code {
            rusqlite::ErrorCode::ConstraintViolation => TicketError::Duplicate(format!(
                "lock '{path}#{symbol}' is already held by another ticket"
            )),
            _ => from_db(db_err(e)),
        },
        _ => from_db(db_err(e)),
    })?;
    Ok(())
}

// ---------------------------------------------------------------- contracts & references (D23)

/// Set/change the symbol contract. Bumps `plan_version` + `contract_mutations`
/// ticket. Caller must check budget/frozen first (see `check_contract_budget`).
/// Contract mutation payload. An empty `public_hash` means not yet AST-validated.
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

/// Upsert a contract from the AST: bumps version **and** stores `public_hash`.
/// Semantic gate (internal refactor without bump) is handled by the caller via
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
    // Three writes (contract, plan_version/mutation, audit) must be atomic: a failure
    // in the middle must not leave a contract updated without audit/version.
    let tx = conn
        .unchecked_transaction()
        .map_err(|e| from_db(db_err(e)))?;
    let contract = upsert_contract_tx(&tx, ws, ticket_id, write, now)?;
    tx.commit().map_err(|e| from_db(db_err(e)))?;
    Ok(contract)
}

/// Contract upsert + audit core without transaction management. Used by
/// `upsert_contract_inner` and `commit_contract_change` (upsert + propagation
/// in one transaction; F2c).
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

/// The ticket that last changed the contract other than `ticket_id` — used as
/// `triggered_by` by the ping-pong breaker (D24). Detection is based on audit history
/// (not notices, which can be acked before an agent mutates): a mutation
/// rapid alternation between two tickets = ping-pong indication.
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

/// True when the symbol contract is already stored with the same `public_hash` —
/// basis of the semantic AST gate (D24 #3): an internal refactor does not bump the version.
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

/// Public symbol referenced by an active parallel ticket's contract or ref
/// (`AUD-D40-09` / `T-D40.9`), including its origin file candidates from the owner manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveParallelContractSymbol {
    pub owner_ticket_id: String,
    pub symbol: String,
    pub public_hash: Option<String>,
    pub origin_paths: Vec<String>,
}

fn origin_paths_for_symbol(files_json: &str, symbol: &str) -> Result<Vec<String>, TicketError> {
    let targets = parse_ticket_files_strict(files_json)?;
    let mut specific = Vec::new();
    let mut all = Vec::new();
    for target in &targets {
        if target.op == mcp_studio_core::tickets::FileOp::Delete {
            continue;
        }
        all.push(target.path.clone());
        if target.symbol.as_deref() == Some(symbol) {
            specific.push(target.path.clone());
        }
    }
    let mut paths = if specific.is_empty() { all } else { specific };
    paths.sort();
    paths.dedup();
    Ok(paths)
}

/// Collect public symbols referenced by `ticket_contracts` / `ticket_refs` of active tickets
/// parallel to `exclude_ticket_id` in `ws` (`AUD-D40-09` / `T-D40.9`).
pub fn active_parallel_contract_symbols(
    conn: &Connection,
    ws: &str,
    exclude_ticket_id: &str,
) -> Result<Vec<ActiveParallelContractSymbol>, TicketError> {
    let mut merged: std::collections::BTreeMap<(String, String), ActiveParallelContractSymbol> =
        std::collections::BTreeMap::new();
    let mut insert = |owner_ticket_id: String,
                      symbol: String,
                      public_hash: Option<String>,
                      files_json: &str|
     -> Result<(), TicketError> {
        let origin_paths = origin_paths_for_symbol(files_json, &symbol)?;
        let parsed_hash = public_hash.filter(|h| !h.is_empty());
        let key = (owner_ticket_id.clone(), symbol.clone());
        match merged.get_mut(&key) {
            Some(existing) => {
                if existing.public_hash.is_none() && parsed_hash.is_some() {
                    existing.public_hash = parsed_hash;
                }
                for path in origin_paths {
                    if !existing.origin_paths.contains(&path) {
                        existing.origin_paths.push(path);
                    }
                }
                existing.origin_paths.sort();
            }
            None => {
                merged.insert(
                    key,
                    ActiveParallelContractSymbol {
                        owner_ticket_id,
                        symbol,
                        public_hash: parsed_hash,
                        origin_paths,
                    },
                );
            }
        }
        Ok(())
    };

    let mut contract_stmt = conn
        .prepare(
            "SELECT c.ticket_id, c.symbol, c.public_hash, t.files_json
             FROM ticket_contracts c
             JOIN tickets t
               ON t.workspace_id = c.workspace_id AND t.id = c.ticket_id
             WHERE c.workspace_id = ?1
               AND c.ticket_id <> ?2
               AND t.state NOT IN ('done','cancelled')
             ORDER BY c.ticket_id, c.symbol",
        )
        .map_err(|e| from_db(db_err(e)))?;
    let contract_rows: Vec<(String, String, String, String)> = contract_stmt
        .query_map(params![ws, exclude_ticket_id], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
        })
        .map_err(|e| from_db(db_err(e)))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| from_db(db_err(e)))?;
    for (owner_ticket_id, symbol, public_hash, files_json) in contract_rows {
        insert(owner_ticket_id, symbol, Some(public_hash), &files_json)?;
    }

    let mut ref_stmt = conn
        .prepare(
            "SELECT r.ref_ticket_id, r.symbol, c.public_hash, t_ref.files_json
             FROM ticket_refs r
             JOIN tickets t_consumer
               ON t_consumer.workspace_id = r.workspace_id AND t_consumer.id = r.ticket_id
             JOIN tickets t_ref
               ON t_ref.workspace_id = r.workspace_id AND t_ref.id = r.ref_ticket_id
             LEFT JOIN ticket_contracts c
               ON c.workspace_id = r.workspace_id
              AND c.ticket_id = r.ref_ticket_id
              AND c.symbol = r.symbol
             WHERE r.workspace_id = ?1
               AND r.ticket_id <> ?2
               AND t_consumer.state NOT IN ('done','cancelled')
               AND t_ref.state NOT IN ('done','cancelled')
             ORDER BY r.ref_ticket_id, r.symbol",
        )
        .map_err(|e| from_db(db_err(e)))?;
    let ref_rows: Vec<(String, String, Option<String>, String)> = ref_stmt
        .query_map(params![ws, exclude_ticket_id], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
        })
        .map_err(|e| from_db(db_err(e)))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| from_db(db_err(e)))?;
    for (owner_ticket_id, symbol, public_hash, files_json) in ref_rows {
        insert(owner_ticket_id, symbol, public_hash, &files_json)?;
    }

    Ok(merged.into_values().collect())
}

/// CURRENT contract version for all refs owned by the ticket — used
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

/// Add a usage reference; baseline = current version of the target contract.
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
            "self-reference is not meaningful".into(),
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
                TicketError::Duplicate("duplicate or cross-workspace ref".into())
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

/// Read edge (D23): record a read; last_version = plan_version of the read ticket.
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

// ---------------------------------------------------------------- propagation (D23)

/// Outgoing refs owned by the ticket (consumer → target) with consumer state.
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

/// Incoming refs to the target ticket — who references this ticket
/// (used by live-plan propagation, D23).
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

/// Incoming read edges to the target ticket (who has read it).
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

/// Execute propagation actions produced by `core::plan_propagation`.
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
                // system sets unfinished (from review/done) + notice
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

// ---------------------------------------------------------------- commit contract (F2c)

/// Commit a ticket contract change in **one transaction**: upsert contract +
/// audit + propagation (notice/`unfinished`) to users. Closes the audit
/// F2c: a failure between upsert and propagation can no longer bump the
/// version without a notice — both are atomic.
///
/// Returns the resulting contract and the number of propagation actions (notice + unfinished).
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

// ---------------------------------------------------------------- anti-livelock (D24)

/// Check budget + frozen before a contract mutation. Error = `ERR_CONTRACT_FROZEN`.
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

/// Ping-pong detector: read mutation history from audit within a time window.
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

/// Ping-pong: freeze both tickets + escalation notice.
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
                "ping-pong detected between {a} and {b}: both frozen; escalate to planner/parent ticket"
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

/// Commit stale check (D24): compare agent `base_versions` against actual contracts.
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
