//! Ticket notices, operator early-action notes (`D27`), and durable
//! `tool_calls` persistence (`T-1.2`/`T-1.4`).

use super::*;

// ---------------------------------------------------------------- notice

#[allow(clippy::too_many_arguments)] // maps 1:1 to SQL columns / audit fields; struct adds boilerplate
pub(super) fn insert_notice(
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

/// Public escalation (D24): `conflict_escalation` notice for the planner.
#[allow(clippy::too_many_arguments)] // maps 1:1 to SQL columns / audit fields; struct adds boilerplate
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

/// Pending notices for a set of tickets (piggybacked on tool responses).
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

/// Ack: the agent re-reads the target ticket plan → the ref baseline is updated to the
/// latest version and related notices are acked.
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

// ---------------------------------------------------------------- operator notes (D27)

/// Add a correction / *early-action* note from the dashboard operator and insert
/// `ticket_notices` (`kind = 'operator_note'`, `state = 'pending'`) for instant piggyback.
pub fn add_ticket_note(
    conn: &Connection,
    ws: &str,
    ticket_id: &str,
    author: &str,
    category: NoteCategory,
    note: &str,
    now: i64,
) -> Result<(TicketNote, String), TicketError> {
    if get_ticket(conn, ws, ticket_id)?.is_none() {
        return Err(TicketError::NotFound);
    }
    let id = new_id("tn");
    conn.execute(
        "INSERT INTO ticket_notes (id, workspace_id, ticket_id, author, category, note, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![id, ws, ticket_id, author, category.as_str(), note, now],
    )
    .map_err(|e| from_db(db_err(e)))?;
    let notice_id = insert_notice(
        conn,
        ws,
        ticket_id,
        "operator",
        category.as_str(),
        NoticeKind::OperatorNote.as_str(),
        note,
        now,
    )?;
    audit(
        conn,
        "user",
        Some(author),
        "ticket.note_added",
        Some(ws),
        Some("ticket"),
        Some(ticket_id),
        &serde_json::json!({
            "note_id": id,
            "category": category.as_str(),
        })
        .to_string(),
        now,
    )?;
    let saved = TicketNote {
        id,
        workspace_id: ws.to_string(),
        ticket_id: ticket_id.to_string(),
        author: author.to_string(),
        category: category.as_str().to_string(),
        note: note.to_string(),
        acked_by_agent: None,
        acked_at: None,
        created_at: now,
    };
    Ok((saved, notice_id))
}

pub fn list_ticket_notes(
    conn: &Connection,
    ws: &str,
    ticket_id: &str,
) -> Result<Vec<TicketNote>, TicketError> {
    let mut stmt = conn
        .prepare(
            "SELECT id, workspace_id, ticket_id, author, category, note,
                    acked_by_agent, acked_at, created_at
             FROM ticket_notes
             WHERE workspace_id = ?1 AND ticket_id = ?2
             ORDER BY created_at ASC",
        )
        .map_err(|e| from_db(db_err(e)))?;
    let rows = stmt
        .query_map(params![ws, ticket_id], |r| {
            Ok(TicketNote {
                id: r.get(0)?,
                workspace_id: r.get(1)?,
                ticket_id: r.get(2)?,
                author: r.get(3)?,
                category: r.get(4)?,
                note: r.get(5)?,
                acked_by_agent: r.get(6)?,
                acked_at: r.get(7)?,
                created_at: r.get(8)?,
            })
        })
        .map_err(|e| from_db(db_err(e)))?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|e| from_db(db_err(e)))
}

/// Unacked operator notes for a set of tickets (piggyback `_operator_notes`).
pub fn pending_ticket_notes(
    conn: &Connection,
    ws: &str,
    ticket_ids: &[String],
) -> Result<Vec<TicketNote>, TicketError> {
    if ticket_ids.is_empty() {
        return Ok(Vec::new());
    }
    let placeholders = ticket_ids.iter().map(|_| "?").collect::<Vec<_>>().join(",");
    let sql = format!(
        "SELECT id, workspace_id, ticket_id, author, category, note,
                acked_by_agent, acked_at, created_at
         FROM ticket_notes
         WHERE workspace_id = ? AND ticket_id IN ({placeholders}) AND acked_at IS NULL
         ORDER BY created_at ASC LIMIT 50"
    );
    let mut stmt = conn.prepare(&sql).map_err(|e| from_db(db_err(e)))?;
    let mut idx_params: Vec<Box<dyn rusqlite::ToSql>> = vec![Box::new(ws.to_string())];
    for t in ticket_ids {
        idx_params.push(Box::new(t.clone()));
    }
    let refs: Vec<&dyn rusqlite::ToSql> = idx_params.iter().map(|b| b.as_ref()).collect();
    let rows = stmt
        .query_map(refs.as_slice(), |r| {
            Ok(TicketNote {
                id: r.get(0)?,
                workspace_id: r.get(1)?,
                ticket_id: r.get(2)?,
                author: r.get(3)?,
                category: r.get(4)?,
                note: r.get(5)?,
                acked_by_agent: r.get(6)?,
                acked_at: r.get(7)?,
                created_at: r.get(8)?,
            })
        })
        .map_err(|e| from_db(db_err(e)))?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|e| from_db(db_err(e)))
}

/// Auto-acknowledge operator notes when an agent calls `ticket.read`.
pub fn ack_ticket_notes(
    conn: &Connection,
    ws: &str,
    ticket_id: &str,
    agent_id: &str,
    now: i64,
) -> Result<u32, TicketError> {
    let n = conn
        .execute(
            "UPDATE ticket_notes SET acked_by_agent = ?1, acked_at = ?2
             WHERE workspace_id = ?3 AND ticket_id = ?4 AND acked_at IS NULL",
            params![agent_id, now, ws, ticket_id],
        )
        .map_err(|e| from_db(db_err(e)))?;
    conn.execute(
        "UPDATE ticket_notices SET state = 'acked'
         WHERE workspace_id = ?1 AND ticket_id = ?2 AND kind = 'operator_note' AND state = 'pending'",
        params![ws, ticket_id],
    )
    .map_err(|e| from_db(db_err(e)))?;
    Ok(n as u32)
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
        rusqlite::Error::SqliteFailure(ef, _)
            if ef.code == rusqlite::ErrorCode::ConstraintViolation
                && matches!(
                    ef.extended_code,
                    rusqlite::ffi::SQLITE_CONSTRAINT_UNIQUE
                        | rusqlite::ffi::SQLITE_CONSTRAINT_PRIMARYKEY
                ) =>
        {
            if ef.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_PRIMARYKEY {
                TicketError::Duplicate("tool_call id already exists".into())
            } else {
                TicketError::Duplicate("idempotency_key already used".into())
            }
        }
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
