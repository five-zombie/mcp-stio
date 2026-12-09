//! SQLite edit provenance & selective revert store (`migrations/0015_edit_provenance.sql`).

use rusqlite::{Connection, OptionalExtension, params};

use crate::db::{DbError, map_sql_err};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvenanceEntry {
    pub id: i64,
    pub workspace_id: String,
    pub ticket_id: String,
    pub agent_id: String,
    pub path: String,
    pub op: String,
    pub before_hash: String,
    pub after_hash: String,
    pub before_content: String,
    pub unified_diff: String,
    pub created_at: i64,
    pub reverted_at: Option<i64>,
}

fn row_to_entry(r: &rusqlite::Row<'_>) -> rusqlite::Result<ProvenanceEntry> {
    Ok(ProvenanceEntry {
        id: r.get(0)?,
        workspace_id: r.get(1)?,
        ticket_id: r.get(2)?,
        agent_id: r.get(3)?,
        path: r.get(4)?,
        op: r.get(5)?,
        before_hash: r.get(6)?,
        after_hash: r.get(7)?,
        before_content: r.get(8)?,
        unified_diff: r.get(9)?,
        created_at: r.get(10)?,
        reverted_at: r.get(11)?,
    })
}

#[allow(clippy::too_many_arguments)]
pub fn record_entry(
    conn: &Connection,
    workspace_id: &str,
    ticket_id: &str,
    agent_id: &str,
    path: &str,
    op: &str,
    before_hash: &str,
    after_hash: &str,
    before_content: &str,
    unified_diff: &str,
    created_at: i64,
) -> Result<i64, DbError> {
    let sql = "INSERT INTO edit_provenance (
        workspace_id, ticket_id, agent_id, path, op,
        before_hash, after_hash, before_content, unified_diff, created_at
    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)";
    conn.execute(
        sql,
        params![
            workspace_id,
            ticket_id,
            agent_id,
            path,
            op,
            before_hash,
            after_hash,
            before_content,
            unified_diff,
            created_at,
        ],
    )
    .map_err(|e| map_sql_err(e, sql))?;
    Ok(conn.last_insert_rowid())
}

pub fn get_entry(
    conn: &Connection,
    workspace_id: &str,
    id: i64,
) -> Result<Option<ProvenanceEntry>, DbError> {
    let sql = "SELECT id, workspace_id, ticket_id, agent_id, path, op,
                      before_hash, after_hash, before_content, unified_diff, created_at, reverted_at
               FROM edit_provenance
               WHERE workspace_id = ?1 AND id = ?2";
    conn.query_row(sql, params![workspace_id, id], row_to_entry)
        .optional()
        .map_err(|e| map_sql_err(e, sql))
}

pub fn list_provenance(
    conn: &Connection,
    workspace_id: &str,
    path: Option<&str>,
    ticket_id: Option<&str>,
    limit: usize,
) -> Result<Vec<ProvenanceEntry>, DbError> {
    let bounded = limit.clamp(1, 200) as i64;
    let sql = "SELECT id, workspace_id, ticket_id, agent_id, path, op,
                      before_hash, after_hash, before_content, unified_diff, created_at, reverted_at
               FROM edit_provenance
               WHERE workspace_id = ?1
                 AND (?2 IS NULL OR path = ?2)
                 AND (?3 IS NULL OR ticket_id = ?3)
               ORDER BY id DESC
               LIMIT ?4";
    let mut stmt = conn.prepare(sql).map_err(|e| map_sql_err(e, sql))?;
    let rows = stmt
        .query_map(
            params![workspace_id, path, ticket_id, bounded],
            row_to_entry,
        )
        .map_err(|e| map_sql_err(e, sql))?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r.map_err(|e| map_sql_err(e, sql))?);
    }
    Ok(out)
}

pub fn mark_reverted(
    conn: &Connection,
    workspace_id: &str,
    id: i64,
    reverted_at: i64,
) -> Result<bool, DbError> {
    let sql = "UPDATE edit_provenance
               SET reverted_at = ?3
               WHERE workspace_id = ?1 AND id = ?2 AND reverted_at IS NULL";
    let n = conn
        .execute(sql, params![workspace_id, id, reverted_at])
        .map_err(|e| map_sql_err(e, sql))?;
    Ok(n > 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::Db;
    use std::path::Path;

    #[test]
    fn records_lists_and_marks_reverted_provenance() {
        let db = Db::open(Path::new(":memory:")).unwrap();
        crate::db::migrate(&db, Path::new(":memory:"), Path::new("/tmp"), 100).unwrap();
        crate::db::seed_dev_workspace(db.conn()).unwrap();

        let id = record_entry(
            db.conn(),
            "ws-dev-0001",
            "t-1",
            "agent-a",
            "src/lib.rs",
            "published",
            "h_before",
            "h_after",
            "fn old() {}\n",
            "--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,1 +1,1 @@\n-fn old() {}\n+fn new() {}\n",
            1_000,
        )
        .unwrap();

        let entries =
            list_provenance(db.conn(), "ws-dev-0001", Some("src/lib.rs"), None, 10).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].id, id);
        assert_eq!(entries[0].agent_id, "agent-a");
        assert!(entries[0].reverted_at.is_none());

        assert!(mark_reverted(db.conn(), "ws-dev-0001", id, 2_000).unwrap());
        let fetched = get_entry(db.conn(), "ws-dev-0001", id).unwrap().unwrap();
        assert_eq!(fetched.reverted_at, Some(2_000));
    }
}
