//! SQLite repository for Global User Profile (`user_profile` singleton) and
//! per-workspace server-side audit cadence state (F23 / D41).

use rusqlite::{Connection, OptionalExtension, params};

use mcp_studio_core::profile::{AutonomyLevel, GlobalUserProfile};

use crate::db::DbError;

/// Load the singleton Global User Profile if configured.
pub fn get_user_profile(conn: &Connection) -> Result<Option<GlobalUserProfile>, DbError> {
    let row = conn
        .query_row(
            "SELECT role, engineering_maturity, autonomy_level, tradeoff_bias,
                    communication_style, pushback_level, negative_constraints_json, updated_at
             FROM user_profile WHERE id = 1",
            [],
            |r| {
                let role: String = r.get(0)?;
                let engineering_maturity: String = r.get(1)?;
                let autonomy_raw: String = r.get(2)?;
                let tradeoff_bias: String = r.get(3)?;
                let communication_style: String = r.get(4)?;
                let pushback_level: String = r.get(5)?;
                let neg_json: String = r.get(6)?;
                let updated_at: i64 = r.get(7)?;
                Ok((
                    role,
                    engineering_maturity,
                    autonomy_raw,
                    tradeoff_bias,
                    communication_style,
                    pushback_level,
                    neg_json,
                    updated_at,
                ))
            },
        )
        .optional()
        .map_err(|e| DbError::Sql(e.to_string()))?;

    let Some((
        role,
        engineering_maturity,
        autonomy_raw,
        tradeoff_bias,
        communication_style,
        pushback_level,
        neg_json,
        updated_at,
    )) = row
    else {
        return Ok(None);
    };

    let autonomy_level =
        AutonomyLevel::parse(&autonomy_raw).unwrap_or(AutonomyLevel::AskOnArchitecture);
    let negative_constraints: Vec<String> = serde_json::from_str(&neg_json).unwrap_or_default();

    Ok(Some(GlobalUserProfile {
        role,
        engineering_maturity,
        autonomy_level,
        tradeoff_bias,
        communication_style,
        pushback_level,
        negative_constraints,
        updated_at,
    }))
}

/// Insert or update the singleton Global User Profile in SQLite.
/// Links `user_id = 1` automatically when the single operator account exists.
pub fn upsert_user_profile(
    conn: &Connection,
    profile: &GlobalUserProfile,
    now: i64,
) -> Result<GlobalUserProfile, DbError> {
    profile.validate().map_err(DbError::Sql)?;
    let has_user: bool = conn
        .query_row("SELECT EXISTS(SELECT 1 FROM users WHERE id = 1)", [], |r| {
            r.get::<_, i64>(0)
        })
        .map(|v| v != 0)
        .unwrap_or(false);
    let user_id: Option<i64> = if has_user { Some(1) } else { None };
    let neg_json =
        serde_json::to_string(&profile.negative_constraints).unwrap_or_else(|_| "[]".to_string());

    conn.execute(
        "INSERT INTO user_profile (
            id, user_id, role, engineering_maturity, autonomy_level,
            tradeoff_bias, communication_style, pushback_level,
            negative_constraints_json, updated_at
         ) VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
         ON CONFLICT(id) DO UPDATE SET
            user_id = COALESCE(excluded.user_id, user_profile.user_id),
            role = excluded.role,
            engineering_maturity = excluded.engineering_maturity,
            autonomy_level = excluded.autonomy_level,
            tradeoff_bias = excluded.tradeoff_bias,
            communication_style = excluded.communication_style,
            pushback_level = excluded.pushback_level,
            negative_constraints_json = excluded.negative_constraints_json,
            updated_at = excluded.updated_at",
        params![
            user_id,
            profile.role.trim(),
            profile.engineering_maturity.trim(),
            profile.autonomy_level.as_str(),
            profile.tradeoff_bias.trim(),
            profile.communication_style.trim(),
            profile.pushback_level.trim(),
            neg_json,
            now,
        ],
    )
    .map_err(|e| DbError::Sql(e.to_string()))?;

    // Saving a user profile automatically clears any previous global opt-out.
    conn.execute(
        "INSERT INTO user_profile_state (id, skipped, skipped_at, updated_at)
         VALUES (1, 0, NULL, ?1)
         ON CONFLICT(id) DO UPDATE SET
            skipped = 0,
            skipped_at = NULL,
            updated_at = excluded.updated_at",
        params![now],
    )
    .map_err(|e| DbError::Sql(e.to_string()))?;

    let mut saved = profile.clone();
    saved.role = profile.role.trim().to_string();
    saved.engineering_maturity = profile.engineering_maturity.trim().to_string();
    saved.tradeoff_bias = profile.tradeoff_bias.trim().to_string();
    saved.communication_style = profile.communication_style.trim().to_string();
    saved.pushback_level = profile.pushback_level.trim().to_string();
    saved.updated_at = now;
    Ok(saved)
}

/// Read whether the user explicitly confirmed skipping Global User Profiling.
pub fn is_user_profile_skipped(conn: &Connection) -> Result<bool, DbError> {
    let val: Option<i64> = conn
        .query_row(
            "SELECT skipped FROM user_profile_state WHERE id = 1",
            [],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| DbError::Sql(e.to_string()))?;
    Ok(val.unwrap_or(0) != 0)
}

/// Persistently record (or clear) the user's explicit opt-out for Global User Profiling.
pub fn set_user_profile_skipped(
    conn: &Connection,
    skipped: bool,
    now: i64,
) -> Result<bool, DbError> {
    let skipped_int = i64::from(skipped);
    let skipped_at = if skipped { Some(now) } else { None };
    conn.execute(
        "INSERT INTO user_profile_state (id, skipped, skipped_at, updated_at)
         VALUES (1, ?1, ?2, ?3)
         ON CONFLICT(id) DO UPDATE SET
            skipped = excluded.skipped,
            skipped_at = excluded.skipped_at,
            updated_at = excluded.updated_at",
        params![skipped_int, skipped_at, now],
    )
    .map_err(|e| DbError::Sql(e.to_string()))?;
    Ok(skipped)
}

/// Clear the saved Global User Profile and reset any opt-out state so an AI agent can re-interview.
pub fn clear_user_profile(conn: &Connection, now: i64) -> Result<(), DbError> {
    conn.execute("DELETE FROM user_profile WHERE id = 1", [])
        .map_err(|e| DbError::Sql(e.to_string()))?;
    set_user_profile_skipped(conn, false, now)?;
    Ok(())
}

/// Increment server-side change counter for audit cadence tracking (called on commit / ticket done).
pub fn record_workspace_audit_change(
    conn: &Connection,
    workspace_id: &str,
    now: i64,
) -> Result<u32, DbError> {
    conn.execute(
        "INSERT INTO workspace_audit_state (workspace_id, changes_since_audit, last_audit_at, updated_at)
         VALUES (?1, 1, NULL, ?2)
         ON CONFLICT(workspace_id) DO UPDATE SET
            changes_since_audit = workspace_audit_state.changes_since_audit + 1,
            updated_at = excluded.updated_at",
        params![workspace_id, now],
    )
    .map_err(|e| DbError::Sql(e.to_string()))?;

    get_workspace_audit_changes(conn, workspace_id)
}

/// Reset server-side change counter after an audit is marked complete.
pub fn reset_workspace_audit_counter(
    conn: &Connection,
    workspace_id: &str,
    now: i64,
) -> Result<(), DbError> {
    conn.execute(
        "INSERT INTO workspace_audit_state (workspace_id, changes_since_audit, last_audit_at, updated_at)
         VALUES (?1, 0, ?2, ?2)
         ON CONFLICT(workspace_id) DO UPDATE SET
            changes_since_audit = 0,
            last_audit_at = excluded.last_audit_at,
            updated_at = excluded.updated_at",
        params![workspace_id, now],
    )
    .map_err(|e| DbError::Sql(e.to_string()))?;
    Ok(())
}

/// Read the current change count since last audit for a workspace.
pub fn get_workspace_audit_changes(conn: &Connection, workspace_id: &str) -> Result<u32, DbError> {
    let val: Option<i64> = conn
        .query_row(
            "SELECT changes_since_audit FROM workspace_audit_state WHERE workspace_id = ?1",
            params![workspace_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| DbError::Sql(e.to_string()))?;
    Ok(val.unwrap_or(0).max(0) as u32)
}

/// Read whether the user persistently declined/skipped automatic profiling for a workspace (AUD-18).
pub fn is_workspace_profiling_skipped(
    conn: &Connection,
    workspace_id: &str,
) -> Result<bool, DbError> {
    let val: Option<i64> = conn
        .query_row(
            "SELECT profiling_skipped FROM workspace_audit_state WHERE workspace_id = ?1",
            params![workspace_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| DbError::Sql(e.to_string()))?;
    Ok(val.unwrap_or(0) != 0)
}

/// Persistently mark profiling as skipped/declined (or re-enabled when `skipped = false`) for a workspace (AUD-18).
pub fn set_workspace_profiling_skipped(
    conn: &Connection,
    workspace_id: &str,
    skipped: bool,
    now: i64,
) -> Result<bool, DbError> {
    let skipped_int = i64::from(skipped);
    let skipped_at = if skipped { Some(now) } else { None };
    conn.execute(
        "INSERT INTO workspace_audit_state
            (workspace_id, changes_since_audit, last_audit_at, updated_at, profiling_skipped, profiling_skipped_at)
         VALUES (?1, 0, NULL, ?2, ?3, ?4)
         ON CONFLICT(workspace_id) DO UPDATE SET
            profiling_skipped = excluded.profiling_skipped,
            profiling_skipped_at = excluded.profiling_skipped_at,
            updated_at = excluded.updated_at",
        params![workspace_id, now, skipped_int, skipped_at],
    )
    .map_err(|e| DbError::Sql(e.to_string()))?;
    Ok(skipped)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{Db, migrate};
    use crate::workspaces::{NewWorkspace, create as create_workspace};

    fn test_db() -> Db {
        let dir = std::env::temp_dir().join(format!(
            "mcp_studio_profile_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("test.db");
        let backups = dir.join("backups");
        std::fs::create_dir_all(&backups).unwrap();
        let db = Db::open(&db_path).unwrap();
        migrate(&db, &db_path, &backups, 1_000).unwrap();
        db
    }

    #[test]
    fn user_profile_singleton_upsert_and_audit_counter_work() {
        let db = test_db();
        assert!(get_user_profile(db.conn()).unwrap().is_none());

        let input = GlobalUserProfile {
            role: "tech_lead".into(),
            engineering_maturity: "staff_systems".into(),
            autonomy_level: AutonomyLevel::ExecuteFirst,
            tradeoff_bias: "pragmatic_value_first".into(),
            communication_style: "concise_direct".into(),
            pushback_level: "sparring_partner".into(),
            negative_constraints: vec!["No premature abstractions".into()],
            updated_at: 0,
        };
        let saved = upsert_user_profile(db.conn(), &input, 2_000).unwrap();
        assert_eq!(saved.updated_at, 2_000);

        let loaded = get_user_profile(db.conn()).unwrap().unwrap();
        assert_eq!(loaded, saved);

        let ws = create_workspace(
            db.conn(),
            &NewWorkspace {
                slug: "ws-prof".into(),
                title: "Profile WS".into(),
                description: String::new(),
                project_dir: "/tmp/ws-prof".into(),
                host: "127.0.0.1".into(),
                preferred_port: None,
                mcp_name: "ws-prof".into(),
                mcp_version: "0.1.0".into(),
                mcp_instructions: String::new(),
                auth_mode: "bearer".into(),
                auto_start: false,
                symbol_source: "auto".into(),
                ignored_paths_json: "[]".into(),
            },
            2_100,
        )
        .unwrap();

        assert_eq!(get_workspace_audit_changes(db.conn(), &ws.id).unwrap(), 0);
        assert_eq!(
            record_workspace_audit_change(db.conn(), &ws.id, 2_200).unwrap(),
            1
        );
        assert_eq!(
            record_workspace_audit_change(db.conn(), &ws.id, 2_300).unwrap(),
            2
        );
        reset_workspace_audit_counter(db.conn(), &ws.id, 2_400).unwrap();
        assert_eq!(get_workspace_audit_changes(db.conn(), &ws.id).unwrap(), 0);

        // AUD-18: persistent per-workspace profiling opt-out
        assert!(!is_workspace_profiling_skipped(db.conn(), &ws.id).unwrap());
        assert!(set_workspace_profiling_skipped(db.conn(), &ws.id, true, 2_500).unwrap());
        assert!(is_workspace_profiling_skipped(db.conn(), &ws.id).unwrap());
        assert!(!set_workspace_profiling_skipped(db.conn(), &ws.id, false, 2_600).unwrap());
        assert!(!is_workspace_profiling_skipped(db.conn(), &ws.id).unwrap());

        // Global user-profiling skip & clear
        assert!(!is_user_profile_skipped(db.conn()).unwrap());
        assert!(set_user_profile_skipped(db.conn(), true, 2_700).unwrap());
        assert!(is_user_profile_skipped(db.conn()).unwrap());
        clear_user_profile(db.conn(), 2_800).unwrap();
        assert!(get_user_profile(db.conn()).unwrap().is_none());
        assert!(!is_user_profile_skipped(db.conn()).unwrap());
    }
}
