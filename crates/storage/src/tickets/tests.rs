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
    crate::db::seed_dev_workspace(db.conn()).unwrap();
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
fn atomic_claim_two_connections_one_winner() {
    let (_dir, db, now) = setup();
    let t = with_conn(&db, |c| {
        create_ticket(c, DEFAULT_WORKSPACE, "T1", "", "[]", None, now)
    })
    .unwrap();

    // Two different connections to the same DB (two agents).
    let dir_path = std::path::PathBuf::from(&_dir);
    let db2 = Db::open(&dir_path.join("t.db")).unwrap();
    let g1 = db.lock().unwrap();
    let claimed1 = try_claim(g1.conn(), DEFAULT_WORKSPACE, &t.id, "agent-A", now, 30_000).unwrap();
    assert!(claimed1.is_some(), "first claim wins");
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
        "double claim rejected (lost, not a false success)"
    );

    // final state: claimed by agent-A
    let final_t = with_conn(&db, |c| get_ticket(c, DEFAULT_WORKSPACE, &t.id).unwrap()).unwrap();
    assert_eq!(final_t.state, "claimed");
    assert_eq!(final_t.owner_agent.as_deref(), Some("agent-A"));
    std::fs::remove_dir_all(&dir_path).ok();
}

#[test]
fn dependency_not_done_blocks_claim() {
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

    // after A is done → B can be claimed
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
fn dependency_cycle_rejected() {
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
    let err = with_conn(&db, |c| add_dependency(c, DEFAULT_WORKSPACE, &b.id, &a.id)).unwrap_err();
    assert!(matches!(err, TicketError::Duplicate(m) if m.contains("cycle")));
}

#[test]
fn invalid_transition_rejected_and_audited() {
    let (_dir, db, now) = setup();
    let t = with_conn(&db, |c| {
        create_ticket(c, DEFAULT_WORKSPACE, "T", "", "[]", None, now)
    })
    .unwrap();
    // open → done directly: not valid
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
            "no longer needed",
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
fn contract_propagation_notice_and_unfinished() {
    let (_dir, db, now) = setup();
    let a = with_conn(&db, |c| {
        create_ticket(c, DEFAULT_WORKSPACE, "A", "", "[]", None, now)
    })
    .unwrap();
    let b = with_conn(&db, |c| {
        create_ticket(c, DEFAULT_WORKSPACE, "B", "", "[]", None, now)
    })
    .unwrap();

    // B references contract foo() from A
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

    // A moves to in_progress then changes contract foo → v2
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

    // Agent A becomes aware mid-work: plan changes → contract v2 / plan v3 (D23)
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

    // Propagation: A plan v3, B is being worked on (ref baseline = plan v2) → notice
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

    // B re-reads A's plan → ack + baseline increases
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
fn referenced_done_ticket_becomes_unfinished() {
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

    // B finished (done) before A changed the contract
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

    // A changes contract foo → contract v2 / plan v3 (explicit propose, D23)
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
fn contract_budget_exhausted_frozen_and_escalate() {
    let (_dir, db, now) = setup();
    let t = with_conn(&db, |c| {
        create_ticket(c, DEFAULT_WORKSPACE, "T", "", "[]", None, now)
    })
    .unwrap();

    for i in 0..2 {
        with_conn(&db, |c| {
            check_contract_budget(c, DEFAULT_WORKSPACE, &t.id, 2)
        })
        .expect("budget available");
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

    // budget exhausted -> frozen
    let err = with_conn(&db, |c| {
        check_contract_budget(c, DEFAULT_WORKSPACE, &t.id, 2)
    })
    .unwrap_err();
    assert!(matches!(err, TicketError::Frozen(m) if m.contains("ERR_CONTRACT_FROZEN")));
    let t2 = with_conn(&db, |c| get_ticket(c, DEFAULT_WORKSPACE, &t.id).unwrap()).unwrap();
    assert!(t2.plan_frozen);
}

#[test]
fn commit_stale_check_rejects_stale_version() {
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

    // B commits with base A v1 — matches → not stale
    let stale = with_conn(&db, |c| {
        commit_stale_check(c, DEFAULT_WORKSPACE, &b.id, &[(a.id.clone(), 1)])
    })
    .unwrap();
    assert!(stale.is_empty());

    // A moves to v2; B still claims v1 → stale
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
fn ping_pong_two_tickets_frozen() {
    let (_dir, db, now) = setup();
    let a = with_conn(&db, |c| {
        create_ticket(c, DEFAULT_WORKSPACE, "A", "", "[]", None, now)
    })
    .unwrap();
    let b = with_conn(&db, |c| {
        create_ticket(c, DEFAULT_WORKSPACE, "B", "", "[]", None, now)
    })
    .unwrap();

    // 4 alternating mutations within window (audit)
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
    let mut got = pair.expect("ping-pong must be detected");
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
fn ping_pong_detected_from_production_commit_contract_change_path() {
    let (_dir, db, now) = setup();
    let a = with_conn(&db, |c| {
        create_ticket(c, DEFAULT_WORKSPACE, "A", "", "[]", None, now)
    })
    .unwrap();
    let b = with_conn(&db, |c| {
        create_ticket(c, DEFAULT_WORKSPACE, "B", "", "[]", None, now)
    })
    .unwrap();

    // 5 alternating mutations A,B,A,B,A through the production path (not fabricated audit).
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
        "triggered_by must be recorded from the production path: {events:?}"
    );
    let pair = mcp_studio_core::tickets::detect_ping_pong(&events, 10_000, 3);
    assert!(
        pair.is_some(),
        "ping-pong must be detected from the production path"
    );
}

#[test]
fn janitor_releases_expired_claim() {
    let (_dir, db, now) = setup();
    let t = with_conn(&db, |c| {
        create_ticket(c, DEFAULT_WORKSPACE, "T", "", "[]", None, now)
    })
    .unwrap();
    with_conn(&db, |c| {
        try_claim(c, DEFAULT_WORKSPACE, &t.id, "agent-1", now, 100)
    })
    .unwrap();

    // First janitor tick past claim expiry enters grace hold (does NOT reject immediately).
    let (released_hold, _deleted) = with_conn(&db, |c| janitor_run(c, now + 200)).unwrap();
    assert_eq!(released_hold, 0);
    let t_hold = with_conn(&db, |c| get_ticket(c, DEFAULT_WORKSPACE, &t.id).unwrap()).unwrap();
    assert_eq!(t_hold.state, "claimed");
    assert!(t_hold.claim_hold_at.is_some());

    // After grace hold expires without extend, janitor releases to `open`.
    let (released, _deleted) = with_conn(&db, |c| {
        janitor_run(
            c,
            now + 200 + mcp_studio_core::tickets::CLAIM_HOLD_GRACE_MS + 1,
        )
    })
    .unwrap();
    assert_eq!(released, 1);
    let t2 = with_conn(&db, |c| get_ticket(c, DEFAULT_WORKSPACE, &t.id).unwrap()).unwrap();
    assert_eq!(t2.state, "open");
    assert!(t2.owner_agent.is_none());
}

#[test]
fn idempotency_key_unique() {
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

    // Same idempotency_key with a new id maps UNIQUE violation to Duplicate.
    let dup_key = ToolCall {
        id: new_id("c"),
        ..call.clone()
    };
    let dup_key_err = with_conn(&db, |c| insert_tool_call(c, &dup_key)).unwrap_err();
    assert!(matches!(
        dup_key_err,
        TicketError::Duplicate(ref m) if m.contains("idempotency_key")
    ));

    // Same primary key id with a different idempotency_key maps PRIMARYKEY to Duplicate.
    let dup_id = ToolCall {
        idempotency_key: Some("key-2".into()),
        ..call.clone()
    };
    let dup_id_err = with_conn(&db, |c| insert_tool_call(c, &dup_id)).unwrap_err();
    assert!(matches!(
        dup_id_err,
        TicketError::Duplicate(ref m) if m.contains("tool_call id")
    ));

    // Missing workspace FK must map to Db(Constraint), never Duplicate.
    let bad_ws = ToolCall {
        id: new_id("c"),
        workspace_id: "ws-does-not-exist".into(),
        idempotency_key: Some("key-fk-ws".into()),
        ..call.clone()
    };
    let bad_ws_err = with_conn(&db, |c| insert_tool_call(c, &bad_ws)).unwrap_err();
    assert!(matches!(bad_ws_err, TicketError::Db(DbError::Constraint)));

    // Missing ticket FK must map to Db(Constraint), never Duplicate.
    let bad_ticket = ToolCall {
        id: new_id("c"),
        ticket_id: Some("t-does-not-exist".into()),
        idempotency_key: Some("key-fk-ticket".into()),
        ..call
    };
    let bad_ticket_err = with_conn(&db, |c| insert_tool_call(c, &bad_ticket)).unwrap_err();
    assert!(matches!(
        bad_ticket_err,
        TicketError::Db(DbError::Constraint)
    ));
}

#[test]
fn cross_workspace_rejected_fk() {
    let (_dir, db, now) = setup();
    let t = with_conn(&db, |c| {
        create_ticket(c, DEFAULT_WORKSPACE, "T", "", "[]", None, now)
    })
    .unwrap();
    // create second workspace directly via SQL
    with_conn(&db, |c| {
        c.execute(
            "INSERT INTO workspaces (id, slug, title, project_dir, mcp_name, mcp_version, auth_mode, created_at, updated_at)
             VALUES ('ws-x', 'x', 'X', '', 'm', '0', 'none', ?1, ?1)",
            params![now],
        )
    })
    .unwrap();
    // cross-workspace dependency is rejected by FK
    let err = with_conn(&db, |c| {
        c.execute(
            "INSERT INTO ticket_dependencies (workspace_id, ticket_id, depends_on_id)
             VALUES ('ws-x', 't-other', ?1)",
            params![t.id],
        )
    })
    .unwrap_err();
    // composite FK requires the ticket in ws-x; fails → constraint
    assert!(matches!(err, rusqlite::Error::SqliteFailure(..)));
}

#[test]
fn semantic_gate_public_hash_preserves_version_on_internal_refactor() {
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

    // same hash → gate detects no change; different hash → changed.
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

    // Upsert without a hash (plan without source) resets the gate → bump becomes possible again.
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
fn upsert_contract_atomic_rollback_when_audit_fails() {
    let (_dir, db, now) = setup();
    let t = with_conn(&db, |c| {
        create_ticket(c, DEFAULT_WORKSPACE, "T", "", "[]", None, now)
    })
    .unwrap();

    // Break `audit_log` so the audit write fails mid-transaction.
    with_conn(&db, |c| c.execute_batch("DROP TABLE audit_log;")).unwrap();

    let err = with_conn(&db, |c| {
        upsert_contract(c, DEFAULT_WORKSPACE, &t.id, "add", "function", "{}", now)
    })
    .unwrap_err();
    assert!(
        matches!(&err, TicketError::Db(_)),
        "must be a DB error: {err}"
    );

    // Rollback: contract not stored, version/mutations unchanged.
    assert!(
        with_conn(&db, |c| get_contract(c, DEFAULT_WORKSPACE, &t.id, "add"))
            .unwrap()
            .is_none()
    );
    let tk = with_conn(&db, |c| get_ticket(c, DEFAULT_WORKSPACE, &t.id))
        .unwrap()
        .unwrap();
    assert_eq!(tk.plan_version, 1, "plan_version did not increase");
    assert_eq!(tk.contract_mutations, 0, "mutation not recorded");
}

#[test]
fn commit_contract_change_single_transaction_and_propagation() {
    let (_dir, db, now) = setup();
    let a = with_conn(&db, |c| {
        create_ticket(c, DEFAULT_WORKSPACE, "A", "", "[]", None, now)
    })
    .unwrap();
    let b = with_conn(&db, |c| {
        create_ticket(c, DEFAULT_WORKSPACE, "B", "", "[]", None, now)
    })
    .unwrap();

    // B references foo() owned by A.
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
    assert_eq!(contract.version, 2, "contract version increases");
    assert!(notified >= 1, "user B is notified");

    let notices = with_conn(&db, |c| {
        pending_notices(c, DEFAULT_WORKSPACE, std::slice::from_ref(&b.id))
    })
    .unwrap();
    assert_eq!(notices.len(), 1);
    assert_eq!(notices[0].kind, "plan_changed");
}

#[test]
fn commit_contract_change_rollback_atomic_when_audit_fails() {
    let (_dir, db, now) = setup();
    let a = with_conn(&db, |c| {
        create_ticket(c, DEFAULT_WORKSPACE, "A", "", "[]", None, now)
    })
    .unwrap();

    // Break audit_log so the audit write fails mid-combined-transaction.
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
    assert!(
        matches!(err, TicketError::Db(_)),
        "must be a DB error: {err}"
    );

    // Rollback: contract not stored, version/mutations unchanged.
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

#[test]
fn knowledge_refs_and_delete_ticket_with_audit() {
    let (_dir, db, now) = setup();
    let t = with_conn(&db, |c| {
        create_ticket_with_refs(
            c,
            DEFAULT_WORKSPACE,
            "Auth Feature",
            "desc",
            r#"["crates/server/src/auth.rs"]"#,
            r#"[".knowledges/features/accounts-auth.md"]"#,
            None,
            now,
        )
    })
    .unwrap();
    assert_eq!(
        t.knowledge_refs_json,
        r#"[".knowledges/features/accounts-auth.md"]"#
    );

    let snap = with_conn(&db, |c| {
        delete_ticket_with_audit(
            c,
            DEFAULT_WORKSPACE,
            &t.id,
            "user",
            Some("admin"),
            "done and merged",
            now + 10,
        )
    })
    .unwrap();
    assert_eq!(snap.id, t.id);
    assert!(with_conn(&db, |c| get_ticket(c, DEFAULT_WORKSPACE, &t.id).unwrap()).is_none());
    let audit_count: i64 = with_conn(&db, |c| {
        Ok::<i64, TicketError>(
            c.query_row(
                "SELECT COUNT(*) FROM audit_log WHERE workspace_id = ?1 AND action = 'ticket.delete' AND target_id = ?2",
                params![DEFAULT_WORKSPACE, t.id],
                |r| r.get(0),
            )
            .unwrap(),
        )
    })
    .unwrap();
    assert_eq!(audit_count, 1);
}

#[test]
fn operator_note_piggyback_and_auto_ack() {
    let (_dir, db, now) = setup();
    let t = with_conn(&db, |c| {
        create_ticket(c, DEFAULT_WORKSPACE, "T", "", "[]", None, now)
    })
    .unwrap();

    let (note, _nid) = with_conn(&db, |c| {
        add_ticket_note(
            c,
            DEFAULT_WORKSPACE,
            &t.id,
            "operator",
            NoteCategory::ScopeWrong,
            "Do not modify db.rs",
            now + 1,
        )
    })
    .unwrap();
    assert_eq!(note.category, "scope_wrong");

    let pending = with_conn(&db, |c| {
        pending_ticket_notes(c, DEFAULT_WORKSPACE, std::slice::from_ref(&t.id))
    })
    .unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].note, "Do not modify db.rs");

    let notices = with_conn(&db, |c| {
        pending_notices(c, DEFAULT_WORKSPACE, std::slice::from_ref(&t.id))
    })
    .unwrap();
    assert!(notices.iter().any(|n| n.kind == "operator_note"));

    let acked = with_conn(&db, |c| {
        ack_ticket_notes(c, DEFAULT_WORKSPACE, &t.id, "agent-1", now + 2)
    })
    .unwrap();
    assert_eq!(acked, 1);
    assert!(
        with_conn(&db, |c| {
            pending_ticket_notes(c, DEFAULT_WORKSPACE, std::slice::from_ref(&t.id))
        })
        .unwrap()
        .is_empty()
    );
}

#[test]
fn virtual_session_expired_to_pending_and_reference_cascade() {
    let (_dir, db, now) = setup();
    let parent = with_conn(&db, |c| {
        create_ticket(
            c,
            DEFAULT_WORKSPACE,
            "Parent",
            "",
            r#"["src/lib.rs"]"#,
            None,
            now,
        )
    })
    .unwrap();
    let child_ref = with_conn(&db, |c| {
        create_ticket(
            c,
            DEFAULT_WORKSPACE,
            "ChildRef",
            "",
            r#"["src/app.rs"]"#,
            None,
            now,
        )
    })
    .unwrap();
    let child_dep = with_conn(&db, |c| {
        create_ticket(
            c,
            DEFAULT_WORKSPACE,
            "ChildDep",
            "",
            r#"["src/cli.rs"]"#,
            None,
            now,
        )
    })
    .unwrap();

    with_conn(&db, |c| {
        upsert_contract(
            c,
            DEFAULT_WORKSPACE,
            &parent.id,
            "init",
            "function",
            "{}",
            now,
        )?;
        add_ref(
            c,
            DEFAULT_WORKSPACE,
            &child_ref.id,
            &parent.id,
            "init",
            "",
            now,
        )?;
        add_dependency(c, DEFAULT_WORKSPACE, &child_dep.id, &parent.id)?;
        try_claim(c, DEFAULT_WORKSPACE, &parent.id, "agent-1", now, 60_000)?;
        add_lock(c, DEFAULT_WORKSPACE, &parent.id, "src/lib.rs", "init")
    })
    .unwrap();

    // First janitor tick past expiry moves virtual session to grace hold (not pending immediately).
    let (moved_hold, _del) = with_conn(&db, |c| janitor_run(c, now + 70_000)).unwrap();
    assert_eq!(moved_hold, 0);
    let p_hold = with_conn(&db, |c| {
        get_ticket(c, DEFAULT_WORKSPACE, &parent.id).unwrap()
    })
    .unwrap();
    assert_eq!(p_hold.state, "claimed");
    assert!(p_hold.claim_hold_at.is_some());

    // After grace hold expires without extend, janitor moves to `pending` + cascade.
    let (moved, _del) = with_conn(&db, |c| {
        janitor_run(
            c,
            now + 70_000 + mcp_studio_core::tickets::CLAIM_HOLD_GRACE_MS + 1,
        )
    })
    .unwrap();
    assert_eq!(moved, 3);

    let p_after = with_conn(&db, |c| {
        get_ticket(c, DEFAULT_WORKSPACE, &parent.id).unwrap()
    })
    .unwrap();
    assert_eq!(p_after.state, "pending");
    assert_eq!(p_after.pending_reason, "expired");

    let cr_after = with_conn(&db, |c| {
        get_ticket(c, DEFAULT_WORKSPACE, &child_ref.id).unwrap()
    })
    .unwrap();
    assert_eq!(cr_after.state, "pending");
    assert_eq!(cr_after.pending_reason, "reference pending");

    let cd_after = with_conn(&db, |c| {
        get_ticket(c, DEFAULT_WORKSPACE, &child_dep.id).unwrap()
    })
    .unwrap();
    assert_eq!(cd_after.state, "pending");
    assert_eq!(cd_after.pending_reason, "reference pending");

    // Resume > 180_000 ms is rejected.
    assert!(
        with_conn(&db, |c| {
            resume_pending_ticket(
                c,
                DEFAULT_WORKSPACE,
                &parent.id,
                "agent-1",
                MAX_VIRTUAL_SESSION_TTL_MS + 1,
                now + 71_000,
            )
        })
        .is_err()
    );

    // Resume <= 180_000 ms restores the parent ticket & all descendants.
    let (resumed, restored) = with_conn(&db, |c| {
        resume_pending_ticket(
            c,
            DEFAULT_WORKSPACE,
            &parent.id,
            "agent-1",
            120_000,
            now + 72_000,
        )
    })
    .unwrap();
    assert_eq!(resumed.state, "claimed");
    assert_eq!(restored.len(), 2);
}

#[test]
fn f11_eager_granular_locks_on_claim_and_cleanup() {
    let (_dir, db, now) = setup();
    let t_alpha = with_conn(&db, |c| {
        create_ticket_with_manifest(
            c,
            DEFAULT_WORKSPACE,
            "Update alpha",
            "",
            Some(TicketCategory::Feature),
            r#"[{"op":"update","path":"src/lib.rs","symbol":"alpha"}]"#,
            r#"[".knowledges/plan.md"]"#,
            None,
            now,
        )
    })
    .unwrap();
    let t_alpha_conflict = with_conn(&db, |c| {
        create_ticket_with_manifest(
            c,
            DEFAULT_WORKSPACE,
            "Also update alpha",
            "",
            Some(TicketCategory::Bugfix),
            r#"[{"op":"update","path":"src/lib.rs","symbol":"alpha"}]"#,
            r#"[".knowledges/plan.md"]"#,
            None,
            now,
        )
    })
    .unwrap();
    let t_beta_parallel = with_conn(&db, |c| {
        create_ticket_with_manifest(
            c,
            DEFAULT_WORKSPACE,
            "Update beta in parallel",
            "",
            Some(TicketCategory::Refactor),
            r#"[{"op":"update","path":"src/lib.rs","symbol":"beta"}]"#,
            r#"[".knowledges/plan.md"]"#,
            None,
            now,
        )
    })
    .unwrap();
    let t_whole_file = with_conn(&db, |c| {
        create_ticket_with_manifest(
            c,
            DEFAULT_WORKSPACE,
            "Whole file rewrite",
            "",
            Some(TicketCategory::Cleanup),
            r#"[{"op":"update","path":"src/lib.rs"}]"#,
            r#"[".knowledges/plan.md"]"#,
            None,
            now,
        )
    })
    .unwrap();

    // 1. Agent 1 claims t_alpha -> eagerly acquires lock `(src/lib.rs, alpha)`.
    let c1 = with_conn(&db, |c| {
        try_claim_with_session(
            c,
            DEFAULT_WORKSPACE,
            &t_alpha.id,
            "agent-1",
            Some("sess-1"),
            now + 1,
            30_000,
        )
    })
    .unwrap()
    .unwrap();
    assert_eq!(c1.ticket_type.as_deref(), Some("feature"));

    // 2. Agent 2 claiming t_alpha_conflict fails fast before opening any buffer!
    let err_same = with_conn(&db, |c| {
        try_claim_with_session(
            c,
            DEFAULT_WORKSPACE,
            &t_alpha_conflict.id,
            "agent-2",
            Some("sess-2"),
            now + 2,
            30_000,
        )
    })
    .unwrap_err();
    assert!(matches!(err_same, TicketError::Duplicate(_)));
    let st_conflict = with_conn(&db, |c| {
        get_ticket(c, DEFAULT_WORKSPACE, &t_alpha_conflict.id).unwrap()
    })
    .unwrap();
    assert_eq!(
        st_conflict.state, "open",
        "failed claim must roll back cleanly"
    );

    // 3. Agent 3 claiming whole-file lock on src/lib.rs also fails fast while alpha is locked.
    let err_whole = with_conn(&db, |c| {
        try_claim_with_session(
            c,
            DEFAULT_WORKSPACE,
            &t_whole_file.id,
            "agent-3",
            Some("sess-3"),
            now + 3,
            30_000,
        )
    })
    .unwrap_err();
    assert!(matches!(err_whole, TicketError::Duplicate(_)));

    // 4. Agent 2 claiming t_beta_parallel (different symbol on same file) succeeds!
    let c2 = with_conn(&db, |c| {
        try_claim_with_session(
            c,
            DEFAULT_WORKSPACE,
            &t_beta_parallel.id,
            "agent-2",
            Some("sess-2"),
            now + 4,
            30_000,
        )
    })
    .unwrap();
    assert!(c2.is_some());

    // 5. Releasing t_alpha & t_beta_parallel frees all locks so t_whole_file can now be claimed.
    with_conn(&db, |c| {
        transition(
            c,
            DEFAULT_WORKSPACE,
            &t_alpha.id,
            TicketState::Open,
            Actor::Agent,
            Some("agent-1"),
            "released",
            now + 5,
        )?;
        transition(
            c,
            DEFAULT_WORKSPACE,
            &t_beta_parallel.id,
            TicketState::Open,
            Actor::Agent,
            Some("agent-2"),
            "released",
            now + 5,
        )
    })
    .unwrap();

    let c_whole = with_conn(&db, |c| {
        try_claim_with_session(
            c,
            DEFAULT_WORKSPACE,
            &t_whole_file.id,
            "agent-3",
            Some("sess-3"),
            now + 6,
            30_000,
        )
    })
    .unwrap();
    assert!(c_whole.is_some());
}

#[test]
fn f22_bug_request_quota_escalation_ownership_and_anti_self_lock() {
    let (_dir, db, now) = setup();
    let sess1 = "sess-worker-1";
    let sess2 = "sess-worker-2";

    // 1. Normal urgency requests are unlimited (> 6 allowed), stay `requested` past 60s.
    for i in 0..7 {
        let files = format!(r#"[{{"op":"update","path":"src/normal_{i}.rs"}}]"#);
        let req = with_conn(&db, |c| {
            create_ticket_request(
                c,
                DEFAULT_WORKSPACE,
                &TicketRequestInput {
                    title: &format!("Normal bug {i}"),
                    description: "",
                    ticket_type: TicketCategory::Bugfix,
                    reason: "normal bug report",
                    evidence: "unit fail",
                    urgency: RequestUrgency::Normal,
                    creator_session_id: sess1,
                    blocked_ticket_id: None,
                    files_json: &files,
                    knowledge_refs_json: r#"[".knowledges/plan.md"]"#,
                },
                now,
            )
        })
        .unwrap();
        assert_eq!(req.state, "requested");
        assert_eq!(req.request_urgency, "normal");
        assert_eq!(req.emergency_at, None);
    }

    // 2. Deduplication rejects another active bugfix touching the same (path, symbol)
    let dup_err = with_conn(&db, |c| {
        create_ticket_request(
            c,
            DEFAULT_WORKSPACE,
            &TicketRequestInput {
                title: "Dup bug",
                description: "",
                ticket_type: TicketCategory::Bugfix,
                reason: "duplicate target",
                evidence: "",
                urgency: RequestUrgency::Normal,
                creator_session_id: sess2,
                blocked_ticket_id: None,
                files_json: r#"[{"op":"update","path":"src/normal_0.rs"}]"#,
                knowledge_refs_json: r#"[".knowledges/plan.md"]"#,
            },
            now + 1,
        )
    })
    .unwrap_err();
    assert!(matches!(dup_err, TicketError::DuplicateActiveBugfix { .. }));

    // 3. Emergency urgency is capped at MAX_ACTIVE_EMERGENCY_PER_SESSION = 5 per session
    let mut emg_ids = Vec::new();
    for i in 0..5 {
        let files = format!(r#"[{{"op":"update","path":"src/emg_{i}.rs","symbol":"fn_{i}"}}]"#);
        let req = with_conn(&db, |c| {
            create_ticket_request(
                c,
                DEFAULT_WORKSPACE,
                &TicketRequestInput {
                    title: &format!("Emergency bug {i}"),
                    description: "",
                    ticket_type: TicketCategory::Bugfix,
                    reason: "critical panic",
                    evidence: "stacktrace",
                    urgency: RequestUrgency::Emergency,
                    creator_session_id: sess1,
                    blocked_ticket_id: None,
                    files_json: &files,
                    knowledge_refs_json: r#"[".knowledges/plan.md"]"#,
                },
                now,
            )
        })
        .unwrap();
        assert_eq!(req.emergency_at, Some(now + EMERGENCY_REVIEW_WINDOW_MS));
        emg_ids.push(req.id);
    }
    // 6th emergency request for sess1 fails with EmergencyQuotaExceeded
    let quota_err = with_conn(&db, |c| {
        create_ticket_request(
            c,
            DEFAULT_WORKSPACE,
            &TicketRequestInput {
                title: "Emergency 6",
                description: "",
                ticket_type: TicketCategory::Bugfix,
                reason: "too many",
                evidence: "",
                urgency: RequestUrgency::Emergency,
                creator_session_id: sess1,
                blocked_ticket_id: None,
                files_json: r#"[{"op":"update","path":"src/emg_5.rs"}]"#,
                knowledge_refs_json: r#"[".knowledges/plan.md"]"#,
            },
            now + 2,
        )
    })
    .unwrap_err();
    assert!(matches!(
        quota_err,
        TicketError::EmergencyQuotaExceeded { active: 5, max: 5 }
    ));

    // Different session (sess2) still has its own 5-ticket emergency quota
    let s2_emg = with_conn(&db, |c| {
        create_ticket_request(
            c,
            DEFAULT_WORKSPACE,
            &TicketRequestInput {
                title: "Sess2 Emergency",
                description: "",
                ticket_type: TicketCategory::Bugfix,
                reason: "isolated quota",
                evidence: "",
                urgency: RequestUrgency::Emergency,
                creator_session_id: sess2,
                blocked_ticket_id: None,
                files_json: r#"[{"op":"update","path":"src/emg_0.rs","symbol":"other_sym"}]"#,
                knowledge_refs_json: r#"[".knowledges/plan.md"]"#,
            },
            now + 3,
        )
    })
    .unwrap();
    assert_eq!(s2_emg.state, "requested");

    // 4. Requested ticket cannot be claimed before review / escalation
    let pending_err = with_conn(&db, |c| {
        try_claim_with_session(
            c,
            DEFAULT_WORKSPACE,
            &emg_ids[0],
            "agent-1",
            Some(sess1),
            now + 10,
            30_000,
        )
    })
    .unwrap_err();
    assert!(matches!(
        pending_err,
        TicketError::RequestReviewPending { .. }
    ));

    // 5. Before 60s, janitor does NOT escalate emergency requests
    let (rel_early, _, esc_early) = with_conn(&db, |c| {
        janitor_run_with_events(c, now + EMERGENCY_REVIEW_WINDOW_MS - 1)
    })
    .unwrap();
    assert_eq!(rel_early, 0);
    assert!(esc_early.is_empty());

    // At 60s, the 5 `now`-created emergency requests escalate while `now+3` waits 3ms more;
    // at 60s+3ms, the 6th emergency request escalates too while normal requests stay `requested`.
    let (_, _, esc_due) = with_conn(&db, |c| {
        janitor_run_with_events(c, now + EMERGENCY_REVIEW_WINDOW_MS)
    })
    .unwrap();
    assert_eq!(esc_due.len(), 5);
    let (_, _, esc_due_2) = with_conn(&db, |c| {
        janitor_run_with_events(c, now + EMERGENCY_REVIEW_WINDOW_MS + 3)
    })
    .unwrap();
    assert_eq!(esc_due_2.len(), 1);
    assert_eq!(esc_due_2[0].1, s2_emg.id);
    let escalated_t = with_conn(&db, |c| {
        get_ticket(c, DEFAULT_WORKSPACE, &emg_ids[0]).unwrap()
    })
    .unwrap();
    assert_eq!(escalated_t.state, "emergency");

    // 6. Another worker (sess2) is blocked from claiming sess1's emergency ticket
    let locked_err = with_conn(&db, |c| {
        try_claim_with_session(
            c,
            DEFAULT_WORKSPACE,
            &emg_ids[0],
            "agent-2",
            Some(sess2),
            now + 70_000,
            30_000,
        )
    })
    .unwrap_err();
    assert!(matches!(locked_err, TicketError::CreatorOwnershipLocked(_)));

    // Releasing ownership lets sess2 claim it
    let released_own = with_conn(&db, |c| {
        release_ticket_ownership(
            c,
            DEFAULT_WORKSPACE,
            &emg_ids[0],
            "handoff to sess2",
            "user",
            Some("lead"),
            now + 71_000,
        )
    })
    .unwrap();
    assert_eq!(released_own.state, "open");
    assert!(released_own.created_by_session_id.is_none());
    let claimed_by_s2 = with_conn(&db, |c| {
        try_claim_with_session(
            c,
            DEFAULT_WORKSPACE,
            &emg_ids[0],
            "agent-2",
            Some(sess2),
            now + 72_000,
            30_000,
        )
    })
    .unwrap();
    assert!(claimed_by_s2.is_some());

    // 7. Anti-self-locking (`blocked_ticket_id`): claiming bugfix pauses blocked ticket and resumes it on `Done`
    let feature_t = with_conn(&db, |c| {
        create_ticket_with_manifest(
            c,
            DEFAULT_WORKSPACE,
            "Feature work",
            "",
            Some(TicketCategory::Feature),
            r#"[{"op":"update","path":"src/shared.rs","symbol":"shared_fn"}]"#,
            r#"[".knowledges/plan.md"]"#,
            None,
            now + 73_000,
        )
    })
    .unwrap();
    with_conn(&db, |c| {
        try_claim_with_session(
            c,
            DEFAULT_WORKSPACE,
            &feature_t.id,
            "agent-1",
            Some(sess1),
            now + 74_000,
            30_000,
        )
    })
    .unwrap()
    .unwrap();

    let blocking_bug = with_conn(&db, |c| {
        create_ticket_request(
            c,
            DEFAULT_WORKSPACE,
            &TicketRequestInput {
                title: "Bug blocking feature",
                description: "",
                ticket_type: TicketCategory::Bugfix,
                reason: "shared_fn has bug",
                evidence: "",
                urgency: RequestUrgency::Normal,
                creator_session_id: sess1,
                blocked_ticket_id: Some(&feature_t.id),
                files_json: r#"[{"op":"update","path":"src/shared.rs","symbol":"shared_fn"}]"#,
                knowledge_refs_json: r#"[".knowledges/plan.md"]"#,
            },
            now + 75_000,
        )
    })
    .unwrap();
    with_conn(&db, |c| {
        approve_ticket_request(
            c,
            DEFAULT_WORKSPACE,
            &blocking_bug.id,
            false,
            None,
            None,
            "user",
            Some("lead"),
            now + 76_000,
        )
    })
    .unwrap();

    // Claiming blocking_bug automatically pauses feature_t (`blocked`) & moves its lock
    with_conn(&db, |c| {
        try_claim_with_session(
            c,
            DEFAULT_WORKSPACE,
            &blocking_bug.id,
            "agent-1",
            Some(sess1),
            now + 77_000,
            30_000,
        )
    })
    .unwrap()
    .unwrap();
    let paused_feature = with_conn(&db, |c| {
        get_ticket(c, DEFAULT_WORKSPACE, &feature_t.id).unwrap()
    })
    .unwrap();
    assert_eq!(paused_feature.state, "blocked");
    assert_eq!(
        paused_feature.pending_reason,
        format!("paused for bugfix {}", blocking_bug.id)
    );

    // Complete blocking_bug -> feature_t automatically resumes to `claimed` with lock restored
    with_conn(&db, |c| {
        transition(
            c,
            DEFAULT_WORKSPACE,
            &blocking_bug.id,
            TicketState::InProgress,
            Actor::Agent,
            Some("agent-1"),
            "fixing",
            now + 78_000,
        )?;
        transition(
            c,
            DEFAULT_WORKSPACE,
            &blocking_bug.id,
            TicketState::Review,
            Actor::Agent,
            Some("agent-1"),
            "ready",
            now + 79_000,
        )?;
        transition(
            c,
            DEFAULT_WORKSPACE,
            &blocking_bug.id,
            TicketState::Done,
            Actor::Agent,
            Some("agent-1"),
            "done",
            now + 80_000,
        )
    })
    .unwrap();
    let resumed_feature = with_conn(&db, |c| {
        get_ticket(c, DEFAULT_WORKSPACE, &feature_t.id).unwrap()
    })
    .unwrap();
    assert_eq!(resumed_feature.state, "claimed");
    assert!(resumed_feature.pending_reason.is_empty());

    // 8. Reject request cancels it and emits `ticket_request_rejected` notice
    let to_reject = with_conn(&db, |c| {
        create_ticket_request(
            c,
            DEFAULT_WORKSPACE,
            &TicketRequestInput {
                title: "Reject me",
                description: "",
                ticket_type: TicketCategory::Bugfix,
                reason: "not needed",
                evidence: "",
                urgency: RequestUrgency::Normal,
                creator_session_id: sess2,
                blocked_ticket_id: None,
                files_json: r#"[{"op":"update","path":"src/rej.rs"}]"#,
                knowledge_refs_json: r#"[".knowledges/plan.md"]"#,
            },
            now + 81_000,
        )
    })
    .unwrap();
    let rejected = with_conn(&db, |c| {
        reject_ticket_request(
            c,
            DEFAULT_WORKSPACE,
            &to_reject.id,
            "out of scope",
            "user",
            Some("lead"),
            now + 82_000,
        )
    })
    .unwrap();
    assert_eq!(rejected.state, "cancelled");
    let notices = with_conn(&db, |c| {
        pending_notices(c, DEFAULT_WORKSPACE, std::slice::from_ref(&to_reject.id)).unwrap()
    });
    assert!(
        notices
            .iter()
            .any(|n| n.kind == "ticket_request_rejected" && n.message.contains("out of scope"))
    );

    // 9. release_ticket_ownership rejects terminal `done`/`cancelled` tickets
    let rel_term_err = with_conn(&db, |c| {
        release_ticket_ownership(
            c,
            DEFAULT_WORKSPACE,
            &to_reject.id,
            "cannot reopen cancelled",
            "user",
            Some("lead"),
            now + 83_000,
        )
    })
    .unwrap_err();
    assert!(matches!(
        rel_term_err,
        TicketError::InvalidTransition { .. }
    ));

    // 10. Deleting a claimed bugfix ticket unpauses its `blocked_ticket_id`
    let bug_del = with_conn(&db, |c| {
        create_ticket_request(
            c,
            DEFAULT_WORKSPACE,
            &TicketRequestInput {
                title: "Delete me while blocking feature",
                description: "",
                ticket_type: TicketCategory::Bugfix,
                reason: "duplicate of upstream",
                evidence: "",
                urgency: RequestUrgency::Normal,
                creator_session_id: sess1,
                blocked_ticket_id: Some(&feature_t.id),
                files_json: r#"[{"op":"update","path":"src/shared.rs","symbol":"shared_fn"}]"#,
                knowledge_refs_json: r#"[".knowledges/plan.md"]"#,
            },
            now + 84_000,
        )
    })
    .unwrap();
    with_conn(&db, |c| {
        approve_ticket_request(
            c,
            DEFAULT_WORKSPACE,
            &bug_del.id,
            false,
            None,
            None,
            "user",
            Some("lead"),
            now + 85_000,
        )?;
        try_claim_with_session(
            c,
            DEFAULT_WORKSPACE,
            &bug_del.id,
            "agent-1",
            Some(sess1),
            now + 86_000,
            30_000,
        )
    })
    .unwrap()
    .unwrap();
    assert_eq!(
        with_conn(&db, |c| get_ticket(c, DEFAULT_WORKSPACE, &feature_t.id)
            .unwrap())
        .unwrap()
        .state,
        "blocked"
    );
    with_conn(&db, |c| {
        delete_ticket_with_audit(
            c,
            DEFAULT_WORKSPACE,
            &bug_del.id,
            "user",
            Some("lead"),
            "superseded",
            now + 87_000,
        )
    })
    .unwrap();
    let resumed_after_del = with_conn(&db, |c| {
        get_ticket(c, DEFAULT_WORKSPACE, &feature_t.id).unwrap()
    })
    .unwrap();
    assert_eq!(resumed_after_del.state, "claimed");
    assert!(resumed_after_del.pending_reason.is_empty());
}

#[test]
fn aud_t4_01_t4_02_unfinished_reclaim_and_renew_lease_timestamps() {
    let (_dir, db, now) = setup();
    let t = with_conn(&db, |c| {
        create_ticket(
            c,
            DEFAULT_WORKSPACE,
            "Reclaimable",
            "",
            r#"["src/lib.rs"]"#,
            None,
            now,
        )
    })
    .unwrap();

    // Claim -> renew_lease must set updated_at == now (NOT now + lease_ms).
    let claimed = with_conn(&db, |c| {
        try_claim_with_session(
            c,
            DEFAULT_WORKSPACE,
            &t.id,
            "agent-a",
            Some("sess-a"),
            now,
            60_000,
        )
    })
    .unwrap()
    .unwrap();
    assert_eq!(claimed.claim_expires_at, Some(now + 60_000));
    assert_eq!(claimed.updated_at, now);

    let t_renew = now + 10_000;
    assert!(
        with_conn(&db, |c| {
            renew_lease(c, DEFAULT_WORKSPACE, &t.id, "agent-a", t_renew, 60_000)
        })
        .unwrap()
    );
    let after_renew = with_conn(&db, |c| get_ticket(c, DEFAULT_WORKSPACE, &t.id))
        .unwrap()
        .unwrap();
    assert_eq!(after_renew.claim_expires_at, Some(t_renew + 60_000));
    assert_eq!(
        after_renew.updated_at, t_renew,
        "renew_lease must record current timestamp in updated_at, not future expiry"
    );

    // Move to in_progress -> review -> done (clears claim_expires_at) -> system marks unfinished.
    for next in [
        TicketState::InProgress,
        TicketState::Review,
        TicketState::Done,
    ] {
        with_conn(&db, |c| {
            transition(
                c,
                DEFAULT_WORKSPACE,
                &t.id,
                next,
                Actor::Agent,
                Some("agent-a"),
                "progress",
                t_renew + 1_000,
            )
        })
        .unwrap();
    }
    let done_t = with_conn(&db, |c| get_ticket(c, DEFAULT_WORKSPACE, &t.id))
        .unwrap()
        .unwrap();
    assert_eq!(done_t.state, "done");
    assert_eq!(
        done_t.claim_expires_at, None,
        "done transition must clear stale claim_expires_at"
    );

    with_conn(&db, |c| {
        transition(
            c,
            DEFAULT_WORKSPACE,
            &t.id,
            TicketState::Unfinished,
            Actor::System,
            None,
            "contract changed",
            t_renew + 2_000,
        )
    })
    .unwrap();

    // AUD-T4-01: unfinished ticket MUST be re-claimable via try_claim_with_session.
    let reclaimed = with_conn(&db, |c| {
        try_claim_with_session(
            c,
            DEFAULT_WORKSPACE,
            &t.id,
            "agent-b",
            Some("sess-b"),
            t_renew + 3_000,
            60_000,
        )
    })
    .unwrap()
    .expect("unfinished ticket must be reclaimable");
    assert_eq!(reclaimed.state, "claimed");
    assert_eq!(reclaimed.owner_agent.as_deref(), Some("agent-b"));
    assert_eq!(reclaimed.mcp_session_id.as_deref(), Some("sess-b"));
}

#[test]
fn plan_c_emergency_approval_duplicate_guard_hold_extend_and_under_review() {
    let (_dir, db, now) = setup();
    let sess1 = "sess-plan-c-1";
    let sess2 = "sess-plan-c-2";

    // I2-C.4: 3-minute request escalation window & `under_review` stops escalation timer.
    let req_review = with_conn(&db, |c| {
        create_ticket_request(
            c,
            DEFAULT_WORKSPACE,
            &TicketRequestInput {
                title: "Under review panic",
                description: "",
                ticket_type: TicketCategory::Bugfix,
                reason: "needs careful lead check",
                evidence: "line 42",
                urgency: RequestUrgency::Emergency,
                creator_session_id: sess1,
                blocked_ticket_id: None,
                files_json: r#"[{"op":"update","path":"src/review.rs"}]"#,
                knowledge_refs_json: r#"[".knowledges/plan.md"]"#,
            },
            now,
        )
    })
    .unwrap();
    assert_eq!(req_review.emergency_at, Some(now + 180_000));

    // Before 3 minutes (e.g. +120s), janitor does NOT escalate.
    let (_, _, esc_120) = with_conn(&db, |c| janitor_run_with_events(c, now + 120_000)).unwrap();
    assert!(esc_120.is_empty());

    // Lead starts evaluation -> state = `under_review`, escalation timer stopped.
    let under_rev = with_conn(&db, |c| {
        start_ticket_request_review(
            c,
            DEFAULT_WORKSPACE,
            &req_review.id,
            "user",
            Some("lead"),
            now + 125_000,
        )
    })
    .unwrap();
    assert_eq!(under_rev.state, "under_review");
    assert_eq!(under_rev.emergency_at, None);
    assert_eq!(under_rev.escalation_paused_remaining_ms, Some(55_000));

    // Even well past 3 minutes (+300s), `under_review` does NOT escalate to `emergency`.
    let (_, _, esc_300) = with_conn(&db, |c| janitor_run_with_events(c, now + 300_000)).unwrap();
    assert!(esc_300.is_empty());
    let still_ur = with_conn(&db, |c| {
        get_ticket(c, DEFAULT_WORKSPACE, &req_review.id).unwrap()
    })
    .unwrap();
    assert_eq!(still_ur.state, "under_review");

    // I2-C.1: approve_ticket_request works from `emergency` -> `open`.
    let req_emg = with_conn(&db, |c| {
        create_ticket_request(
            c,
            DEFAULT_WORKSPACE,
            &TicketRequestInput {
                title: "Auto escalated emergency",
                description: "",
                ticket_type: TicketCategory::Bugfix,
                reason: "panic in emg",
                evidence: "trace",
                urgency: RequestUrgency::Emergency,
                creator_session_id: sess1,
                blocked_ticket_id: None,
                files_json: r#"[{"op":"update","path":"src/emg.rs"}]"#,
                knowledge_refs_json: r#"[".knowledges/plan.md"]"#,
            },
            now + 301_000,
        )
    })
    .unwrap();
    let (_, _, esc_emg) = with_conn(&db, |c| {
        janitor_run_with_events(c, now + 301_000 + EMERGENCY_REVIEW_WINDOW_MS)
    })
    .unwrap();
    assert_eq!(esc_emg.len(), 1);
    let approved_emg = with_conn(&db, |c| {
        approve_ticket_request(
            c,
            DEFAULT_WORKSPACE,
            &req_emg.id,
            true,
            None,
            None,
            "user",
            Some("lead"),
            now + 500_000,
        )
    })
    .unwrap();
    assert_eq!(approved_emg.state, "open");
    assert!(approved_emg.created_by_session_id.is_none());

    // I2-C.2: `duplicate_resolved` must NOT cancel overlapping request if done bugfix has no applied provenance.
    let done_no_prov = with_conn(&db, |c| {
        create_ticket_with_manifest(
            c,
            DEFAULT_WORKSPACE,
            "Bugfix without commit",
            "",
            Some(TicketCategory::Bugfix),
            r#"[{"op":"update","path":"src/review.rs"}]"#,
            r#"[".knowledges/plan.md"]"#,
            None,
            now + 501_000,
        )
    })
    .unwrap();
    with_conn(&db, |c| {
        try_claim_with_session(
            c,
            DEFAULT_WORKSPACE,
            &done_no_prov.id,
            "a1",
            Some(sess2),
            now + 502_000,
            180_000,
        )?;
        transition(
            c,
            DEFAULT_WORKSPACE,
            &done_no_prov.id,
            TicketState::InProgress,
            Actor::Agent,
            Some("a1"),
            "work",
            now + 503_000,
        )?;
        transition(
            c,
            DEFAULT_WORKSPACE,
            &done_no_prov.id,
            TicketState::Review,
            Actor::Agent,
            Some("a1"),
            "rev",
            now + 504_000,
        )?;
        transition(
            c,
            DEFAULT_WORKSPACE,
            &done_no_prov.id,
            TicketState::Done,
            Actor::Agent,
            Some("a1"),
            "done",
            now + 505_000,
        )
    })
    .unwrap();
    let req_still_alive = with_conn(&db, |c| {
        get_ticket(c, DEFAULT_WORKSPACE, &req_review.id).unwrap()
    })
    .unwrap();
    assert_eq!(
        req_still_alive.state, "under_review",
        "request must NOT be cancelled as duplicate_resolved without applied provenance"
    );

    // When a bugfix DOES have applied provenance (and disk file if project_dir exists), duplicate_resolved triggers.
    let done_with_prov = with_conn(&db, |c| {
        create_ticket_with_manifest(
            c,
            DEFAULT_WORKSPACE,
            "Bugfix with applied edit",
            "",
            Some(TicketCategory::Bugfix),
            r#"[{"op":"update","path":"src/review.rs"}]"#,
            r#"[".knowledges/plan.md"]"#,
            None,
            now + 506_000,
        )
    })
    .unwrap();
    with_conn(&db, |c| {
        try_claim_with_session(
            c,
            DEFAULT_WORKSPACE,
            &done_with_prov.id,
            "a1",
            Some(sess2),
            now + 507_000,
            180_000,
        )?;
        crate::edit_provenance::record_entry(
            c,
            DEFAULT_WORKSPACE,
            &done_with_prov.id,
            "a1",
            "src/review.rs",
            "published",
            "h0",
            "h1",
            "old",
            "@@ -1 +1 @@",
            now + 508_000,
        )?;
        transition(
            c,
            DEFAULT_WORKSPACE,
            &done_with_prov.id,
            TicketState::InProgress,
            Actor::Agent,
            Some("a1"),
            "work",
            now + 509_000,
        )?;
        transition(
            c,
            DEFAULT_WORKSPACE,
            &done_with_prov.id,
            TicketState::Review,
            Actor::Agent,
            Some("a1"),
            "rev",
            now + 510_000,
        )?;
        transition(
            c,
            DEFAULT_WORKSPACE,
            &done_with_prov.id,
            TicketState::Done,
            Actor::Agent,
            Some("a1"),
            "done",
            now + 511_000,
        )
    })
    .unwrap();
    let dup_closed = with_conn(&db, |c| {
        get_ticket(c, DEFAULT_WORKSPACE, &req_review.id).unwrap()
    })
    .unwrap();
    assert_eq!(dup_closed.state, "cancelled");
    assert_eq!(dup_closed.pending_reason, "duplicate_resolved");

    // I2-C.3: 3-min claim -> hold (not rejected) -> 1x extend max 10 min -> 2nd extend rejected; pause protects in-flight.
    let work_t = with_conn(&db, |c| {
        create_ticket_with_manifest(
            c,
            DEFAULT_WORKSPACE,
            "Hold and extend ticket",
            "",
            Some(TicketCategory::Feature),
            r#"[{"op":"update","path":"src/work.rs"}]"#,
            r#"[".knowledges/plan.md"]"#,
            None,
            now + 600_000,
        )
    })
    .unwrap();
    // Priority steering blocks sess1 when steered to sess2.
    with_conn(&db, |c| {
        set_ticket_priority_session(
            c,
            DEFAULT_WORKSPACE,
            &work_t.id,
            Some(sess2),
            "user",
            Some("lead"),
            now + 601_000,
        )
    })
    .unwrap();
    let prio_err = with_conn(&db, |c| {
        try_claim_with_session(
            c,
            DEFAULT_WORKSPACE,
            &work_t.id,
            "a1",
            Some(sess1),
            now + 602_000,
            180_000,
        )
    })
    .unwrap_err();
    assert!(matches!(prio_err, TicketError::CreatorOwnershipLocked(_)));

    let t_claim = now + 603_000;
    with_conn(&db, |c| {
        try_claim_with_session(
            c,
            DEFAULT_WORKSPACE,
            &work_t.id,
            "a2",
            Some(sess2),
            t_claim,
            180_000,
        )
    })
    .unwrap()
    .unwrap();

    // Pause while in-flight protects claim even past 180s.
    with_conn(&db, |c| {
        pause_claim_timer(c, DEFAULT_WORKSPACE, &work_t.id, t_claim + 170_000)
    })
    .unwrap();
    let (rel_paused, _) = with_conn(&db, |c| janitor_run(c, t_claim + 250_000)).unwrap();
    assert_eq!(rel_paused, 0);
    with_conn(&db, |c| {
        resume_claim_timer(c, DEFAULT_WORKSPACE, &work_t.id, t_claim + 250_000)
    })
    .unwrap();
    let after_resume = with_conn(&db, |c| {
        get_ticket(c, DEFAULT_WORKSPACE, &work_t.id).unwrap()
    })
    .unwrap();
    assert!(after_resume.claim_expires_at.unwrap() > t_claim + 250_000);

    // Expire the shifted lease -> enters hold, NOT released/rejected.
    let exp_time = after_resume.claim_expires_at.unwrap() + 1;
    let (rel_hold, _) = with_conn(&db, |c| janitor_run(c, exp_time)).unwrap();
    assert_eq!(rel_hold, 0);
    let held = with_conn(&db, |c| {
        get_ticket(c, DEFAULT_WORKSPACE, &work_t.id).unwrap()
    })
    .unwrap();
    assert_eq!(held.state, "claimed");
    assert!(held.claim_hold_at.is_some());

    // Extending > 10 minutes fails; extending <= 10 minutes once succeeds and clears hold.
    let too_long = with_conn(&db, |c| {
        extend_ticket_claim(
            c,
            DEFAULT_WORKSPACE,
            &work_t.id,
            "a2",
            Some(sess2),
            false,
            MAX_CLAIM_EXTEND_MS + 1,
            exp_time + 1_000,
        )
    })
    .unwrap_err();
    assert!(matches!(too_long, TicketError::Duplicate(_)));

    let extended = with_conn(&db, |c| {
        extend_ticket_claim(
            c,
            DEFAULT_WORKSPACE,
            &work_t.id,
            "a2",
            Some(sess2),
            false,
            MAX_CLAIM_EXTEND_MS,
            exp_time + 1_000,
        )
    })
    .unwrap();
    assert_eq!(extended.claim_hold_at, None);
    assert_eq!(extended.claim_extended_count, 1);
    assert_eq!(
        extended.claim_expires_at,
        Some(exp_time + 1_000 + MAX_CLAIM_EXTEND_MS)
    );

    // Second extend by worker is rejected.
    let second_ext = with_conn(&db, |c| {
        extend_ticket_claim(
            c,
            DEFAULT_WORKSPACE,
            &work_t.id,
            "a2",
            Some(sess2),
            false,
            60_000,
            exp_time + 2_000,
        )
    })
    .unwrap_err();
    assert!(matches!(second_ext, TicketError::ClaimExtendExhausted));
}

#[test]
fn effort_s_claim_auto_extends_without_hold_then_releases_on_second_expiry() {
    use mcp_studio_core::capability::{
        EffortEstimate, TicketRequirements, WorkspaceCapabilityPolicy,
    };

    let (_dir, db, now) = setup();
    let custom_s_window_ms = 120_000;
    let (t_s, t_paused) = with_conn(&db, |c| {
        crate::capability::set_workspace_policy(
            c,
            DEFAULT_WORKSPACE,
            &WorkspaceCapabilityPolicy {
                s_claim_window_ms: custom_s_window_ms,
                ..WorkspaceCapabilityPolicy::default()
            },
            "user",
            Some("op"),
            now,
        )
        .unwrap();
        let req = TicketRequirements {
            effort_estimate: EffortEstimate::S,
            ..TicketRequirements::default()
        };
        let t_s = create_ticket_with_manifest_and_requirements(
            c,
            DEFAULT_WORKSPACE,
            "Effort S auto-extend",
            "",
            None,
            "[]",
            "[]",
            &req,
            None,
            now,
        )
        .unwrap();
        let t_paused = create_ticket_with_manifest_and_requirements(
            c,
            DEFAULT_WORKSPACE,
            "Effort S paused",
            "",
            None,
            "[]",
            "[]",
            &req,
            None,
            now,
        )
        .unwrap();
        let c1 = try_claim_with_capability(
            c,
            DEFAULT_WORKSPACE,
            &t_s.id,
            "a-s",
            Some("sess-s"),
            None,
            now,
            None,
        )
        .unwrap()
        .unwrap();
        assert_eq!(c1.ticket.claim_expires_at, Some(now + custom_s_window_ms));
        assert_eq!(c1.ticket.claim_extended_count, 0);

        try_claim_with_capability(
            c,
            DEFAULT_WORKSPACE,
            &t_paused.id,
            "a-p",
            Some("sess-p"),
            None,
            now,
            None,
        )
        .unwrap()
        .unwrap();
        assert!(pause_claim_timer(c, DEFAULT_WORKSPACE, &t_paused.id, now + 10).unwrap());
        (t_s, t_paused)
    });

    // First expiry auto-extends effort=s in place without setting claim_hold_at; paused ticket is untouched.
    let exp1 = now + custom_s_window_ms + 1;
    let (released1, _) = with_conn(&db, |c| janitor_run(c, exp1)).unwrap();
    assert_eq!(released1, 0);
    with_conn(&db, |c| {
        let after_ext = get_ticket(c, DEFAULT_WORKSPACE, &t_s.id).unwrap().unwrap();
        assert_eq!(after_ext.state, "claimed");
        assert_eq!(after_ext.claim_hold_at, None);
        assert_eq!(after_ext.claim_extended_count, 1);
        assert_eq!(after_ext.claim_expires_at, Some(exp1 + custom_s_window_ms));
        // Budget exhausted -> direct call is a no-op.
        assert_eq!(
            auto_extend_s_claim(c, DEFAULT_WORKSPACE, &t_s.id, exp1 + custom_s_window_ms + 1)
                .unwrap(),
            None
        );

        let paused = get_ticket(c, DEFAULT_WORKSPACE, &t_paused.id)
            .unwrap()
            .unwrap();
        assert_eq!(paused.claim_extended_count, 0);
        assert!(paused.claim_paused_at.is_some());

        let auto_audit: i64 = c
            .query_row(
                "SELECT COUNT(*) FROM audit_log
                 WHERE workspace_id = ?1 AND target_id = ?2 AND action = 'ticket.claim_auto_extended'",
                params![DEFAULT_WORKSPACE, t_s.id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(auto_audit, 1);
    });

    // Second expiry releases the ticket back to open cleanly.
    let exp2 = exp1 + custom_s_window_ms + 1;
    let (released2, _) = with_conn(&db, |c| janitor_run(c, exp2)).unwrap();
    assert_eq!(released2, 1);
    with_conn(&db, |c| {
        let released = get_ticket(c, DEFAULT_WORKSPACE, &t_s.id).unwrap().unwrap();
        assert_eq!(released.state, "open");
        assert_eq!(released.owner_agent, None);
        assert_eq!(released.claim_hold_at, None);
        assert_eq!(released.claim_extended_count, 0);

        let expired_audit: i64 = c
            .query_row(
                "SELECT COUNT(*) FROM audit_log
                 WHERE workspace_id = ?1 AND target_id = ?2 AND action = 'ticket.lease_expired'",
                params![DEFAULT_WORKSPACE, t_s.id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(expired_audit, 1);
    });
}

#[test]
fn t_sh_12b_parse_ticket_files_strict_and_acquire_manifest_locks_fail_closed() {
    let (_dir, db, now) = setup();
    assert!(parse_ticket_files_strict("{not-json").is_err());
    assert!(parse_ticket_files("{not-json").is_empty());

    let t = with_conn(&db, |c| {
        create_ticket(c, DEFAULT_WORKSPACE, "T", "", "[]", None, now)
    })
    .unwrap();
    let err = with_conn(&db, |c| {
        acquire_manifest_locks(c, DEFAULT_WORKSPACE, &t.id, "{not-json")
    })
    .unwrap_err();
    assert!(matches!(err, TicketError::Db(DbError::Sql(_))));
}

#[test]
fn t_d40_1_janitor_protects_referenced_blocked_tickets_from_expiry() {
    let (_dir, db, now) = setup();
    let expired_at = now - 10;

    let (pinned_id, active_blocker_id, unref_id, self_ref_id, cross_ws_target_id) = with_conn(
        &db,
        |c| {
            c.execute(
                "INSERT INTO workspaces (id, slug, title, project_dir, mcp_name, mcp_version, auth_mode, created_at, updated_at)
                 VALUES ('ws-other', 'other', 'Other', '', 'm', '0', 'none', ?1, ?1)",
                params![now],
            )
            .unwrap();

            let pinned = create_ticket(
                c,
                DEFAULT_WORKSPACE,
                "Pinned blocked ticket",
                "",
                "[]",
                Some(expired_at),
                now,
            )
            .unwrap();
            let blocker =
                create_ticket(c, DEFAULT_WORKSPACE, "Active blocker", "", "[]", None, now).unwrap();
            c.execute(
                "UPDATE tickets SET state = 'blocked', pending_reason = ?1 WHERE workspace_id = ?2 AND id = ?3",
                params![format!("paused for bugfix {}", blocker.id), DEFAULT_WORKSPACE, pinned.id],
            )
            .unwrap();
            c.execute(
                "UPDATE tickets SET state = 'claimed', owner_agent = 'agent-1', blocked_ticket_id = ?1 WHERE workspace_id = ?2 AND id = ?3",
                params![pinned.id, DEFAULT_WORKSPACE, blocker.id],
            )
            .unwrap();

            let unref = create_ticket(
                c,
                DEFAULT_WORKSPACE,
                "Unreferenced blocked ticket",
                "",
                "[]",
                Some(expired_at),
                now,
            )
            .unwrap();
            c.execute(
                "UPDATE tickets SET state = 'blocked' WHERE workspace_id = ?1 AND id = ?2",
                params![DEFAULT_WORKSPACE, unref.id],
            )
            .unwrap();

            let self_ref = create_ticket(
                c,
                DEFAULT_WORKSPACE,
                "Self-referencing blocked ticket",
                "",
                "[]",
                Some(expired_at),
                now,
            )
            .unwrap();
            c.execute(
                "UPDATE tickets SET state = 'blocked', blocked_ticket_id = ?1 WHERE workspace_id = ?2 AND id = ?1",
                params![self_ref.id, DEFAULT_WORKSPACE],
            )
            .unwrap();

            // Active ticket in another workspace must not pin a blocked ticket in DEFAULT_WORKSPACE.
            let cross_ws_target = create_ticket(
                c,
                DEFAULT_WORKSPACE,
                "Cross-workspace target",
                "",
                "[]",
                Some(expired_at),
                now,
            )
            .unwrap();
            c.execute(
                "UPDATE tickets SET state = 'blocked' WHERE workspace_id = ?1 AND id = ?2",
                params![DEFAULT_WORKSPACE, cross_ws_target.id],
            )
            .unwrap();
            let other_ws_ref =
                create_ticket(c, "ws-other", "Other workspace ticket", "", "[]", None, now)
                    .unwrap();
            c.execute(
                "UPDATE tickets SET state = 'claimed', blocked_ticket_id = ?1 WHERE workspace_id = 'ws-other' AND id = ?2",
                params![cross_ws_target.id, other_ws_ref.id],
            )
            .unwrap();

            (
                pinned.id,
                blocker.id,
                unref.id,
                self_ref.id,
                cross_ws_target.id,
            )
        },
    );

    // Only unreferenced, self-referencing, and cross-workspace-referenced expired blocked tickets are deleted.
    let (released, deleted) = with_conn(&db, |c| janitor_run(c, now)).unwrap();
    assert_eq!(released, 0);
    assert_eq!(deleted, 3);

    with_conn(&db, |c| {
        let pinned = get_ticket(c, DEFAULT_WORKSPACE, &pinned_id)
            .unwrap()
            .unwrap();
        assert_eq!(pinned.state, "blocked");
        assert!(
            get_ticket(c, DEFAULT_WORKSPACE, &unref_id)
                .unwrap()
                .is_none()
        );
        assert!(
            get_ticket(c, DEFAULT_WORKSPACE, &self_ref_id)
                .unwrap()
                .is_none()
        );
        assert!(
            get_ticket(c, DEFAULT_WORKSPACE, &cross_ws_target_id)
                .unwrap()
                .is_none()
        );
        let pinned_audit: i64 = c
            .query_row(
                "SELECT COUNT(*) FROM audit_log
                 WHERE workspace_id = ?1 AND target_id = ?2 AND action = 'ticket.expired_deleted'",
                params![DEFAULT_WORKSPACE, pinned_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(pinned_audit, 0);
    });

    // Terminal blocker (`done` or `cancelled`) no longer pins an orphaned blocked ticket.
    with_conn(&db, |c| {
        c.execute(
            "UPDATE tickets SET state = 'done' WHERE workspace_id = ?1 AND id = ?2",
            params![DEFAULT_WORKSPACE, active_blocker_id],
        )
        .unwrap();
    });
    let (_, deleted_after_done) = with_conn(&db, |c| janitor_run(c, now + 1)).unwrap();
    assert_eq!(deleted_after_done, 1);
    with_conn(&db, |c| {
        assert!(
            get_ticket(c, DEFAULT_WORKSPACE, &pinned_id)
                .unwrap()
                .is_none()
        );
        let pinned_audit: i64 = c
            .query_row(
                "SELECT COUNT(*) FROM audit_log
                 WHERE workspace_id = ?1 AND target_id = ?2 AND action = 'ticket.expired_deleted'",
                params![DEFAULT_WORKSPACE, pinned_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(pinned_audit, 1);
    });

    // If an expired `open` blocker restores a paused expired `blocked` ticket to `open`,
    // the restored ticket is NOT silently deleted without audit on the same janitor tick.
    let (restored_id, expired_blocker_id) = with_conn(&db, |c| {
        let paused = create_ticket(
            c,
            DEFAULT_WORKSPACE,
            "Paused expired ticket",
            "",
            "[]",
            Some(expired_at),
            now,
        )
        .unwrap();
        let exp_blocker = create_ticket(
            c,
            DEFAULT_WORKSPACE,
            "Expired open blocker",
            "",
            "[]",
            Some(expired_at),
            now,
        )
        .unwrap();
        c.execute(
            "UPDATE tickets SET state = 'blocked', pending_reason = ?1 WHERE workspace_id = ?2 AND id = ?3",
            params![
                format!("paused for bugfix {}", exp_blocker.id),
                DEFAULT_WORKSPACE,
                paused.id
            ],
        )
        .unwrap();
        c.execute(
            "UPDATE tickets SET blocked_ticket_id = ?1 WHERE workspace_id = ?2 AND id = ?3",
            params![paused.id, DEFAULT_WORKSPACE, exp_blocker.id],
        )
        .unwrap();
        (paused.id, exp_blocker.id)
    });

    let (_, del_tick_1) = with_conn(&db, |c| janitor_run(c, now + 2)).unwrap();
    assert_eq!(del_tick_1, 1);
    with_conn(&db, |c| {
        assert!(
            get_ticket(c, DEFAULT_WORKSPACE, &expired_blocker_id)
                .unwrap()
                .is_none()
        );
        let restored = get_ticket(c, DEFAULT_WORKSPACE, &restored_id)
            .unwrap()
            .unwrap();
        assert_eq!(restored.state, "open");
        let restored_audit: i64 = c
            .query_row(
                "SELECT COUNT(*) FROM audit_log
                 WHERE workspace_id = ?1 AND target_id = ?2 AND action = 'ticket.expired_deleted'",
                params![DEFAULT_WORKSPACE, restored_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(restored_audit, 0);
    });

    // Next tick cleanly audits and deletes the now-unreferenced expired `open` ticket.
    let (_, del_tick_2) = with_conn(&db, |c| janitor_run(c, now + 3)).unwrap();
    assert_eq!(del_tick_2, 1);
    with_conn(&db, |c| {
        assert!(
            get_ticket(c, DEFAULT_WORKSPACE, &restored_id)
                .unwrap()
                .is_none()
        );
        let restored_audit: i64 = c
            .query_row(
                "SELECT COUNT(*) FROM audit_log
                 WHERE workspace_id = ?1 AND target_id = ?2 AND action = 'ticket.expired_deleted'",
                params![DEFAULT_WORKSPACE, restored_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(restored_audit, 1);
    });
}

#[test]
fn t_d40_2_pause_and_restore_supports_refactor_bugfix_and_exact_id_match() {
    let (_dir, db, now) = setup();
    let sess = "sess-d40-2-storage";

    let (feature_id, refactor_id, legacy_id, prefix_guard_id) = with_conn(&db, |c| {
        let feature_t = create_ticket_with_manifest(
            c,
            DEFAULT_WORKSPACE,
            "Feature work",
            "",
            Some(TicketCategory::Feature),
            r#"[{"op":"update","path":"src/shared.rs","symbol":"shared_fn"}]"#,
            r#"[".knowledges/plan.md"]"#,
            None,
            now,
        )
        .unwrap();
        try_claim_with_session(
            c,
            DEFAULT_WORKSPACE,
            &feature_t.id,
            "agent-1",
            Some(sess),
            now + 1,
            30_000,
        )
        .unwrap()
        .unwrap();

        // Refactor splits lock their source file at file level (AUD-D40-07).
        let refactor_t = create_ticket_with_manifest(
            c,
            DEFAULT_WORKSPACE,
            "Refactor split",
            "",
            Some(TicketCategory::Refactor),
            r#"[{"op":"update","path":"src/shared.rs"}]"#,
            r#"[".knowledges/plan.md"]"#,
            None,
            now + 2,
        )
        .unwrap();
        c.execute(
            "UPDATE tickets SET blocked_ticket_id = ?1 WHERE workspace_id = ?2 AND id = ?3",
            params![feature_t.id, DEFAULT_WORKSPACE, refactor_t.id],
        )
        .unwrap();

        // Claiming the refactor ticket pauses the feature ticket with a refactor-specific reason.
        try_claim_with_session(
            c,
            DEFAULT_WORKSPACE,
            &refactor_t.id,
            "agent-1",
            Some(sess),
            now + 3,
            30_000,
        )
        .unwrap()
        .unwrap();

        let paused = get_ticket(c, DEFAULT_WORKSPACE, &feature_t.id)
            .unwrap()
            .unwrap();
        assert_eq!(paused.state, "blocked");
        assert_eq!(
            paused.pending_reason,
            format!("paused for refactor {}", refactor_t.id)
        );

        let pause_meta: String = c
            .query_row(
                "SELECT metadata_json FROM audit_log
                 WHERE workspace_id = ?1 AND target_id = ?2 AND action = 'ticket.paused_for_bugfix'
                 ORDER BY created_at DESC, rowid DESC LIMIT 1",
                params![DEFAULT_WORKSPACE, feature_t.id],
                |r| r.get(0),
            )
            .unwrap();
        let meta: serde_json::Value = serde_json::from_str(&pause_meta).unwrap();
        assert_eq!(meta["blocker_ticket_type"], "refactor");
        assert_eq!(
            meta["pending_reason"],
            format!("paused for refactor {}", refactor_t.id)
        );

        // Legacy ticket paused with "paused for bugfix <id>" still restores cleanly.
        let legacy_t = create_ticket(
            c,
            DEFAULT_WORKSPACE,
            "Legacy paused ticket",
            "",
            "[]",
            None,
            now + 4,
        )
        .unwrap();
        c.execute(
            "UPDATE tickets SET state = 'blocked', pending_reason = ?1 WHERE workspace_id = ?2 AND id = ?3",
            params![
                format!("paused for bugfix {}", refactor_t.id),
                DEFAULT_WORKSPACE,
                legacy_t.id
            ],
        )
        .unwrap();
        restore_paused_blocked_ticket(c, DEFAULT_WORKSPACE, &refactor_t.id, &legacy_t.id, now + 5)
            .unwrap();
        let legacy_after = get_ticket(c, DEFAULT_WORKSPACE, &legacy_t.id)
            .unwrap()
            .unwrap();
        assert_eq!(legacy_after.state, "open");
        assert!(legacy_after.pending_reason.is_empty());

        // Prefix collision (`<id>9`) must NOT be mistakenly restored when `<id>` finishes.
        let prefix_t = create_ticket(
            c,
            DEFAULT_WORKSPACE,
            "Prefix collision guard",
            "",
            "[]",
            None,
            now + 6,
        )
        .unwrap();
        c.execute(
            "UPDATE tickets SET state = 'blocked', pending_reason = ?1 WHERE workspace_id = ?2 AND id = ?3",
            params![
                format!("paused for refactor {}9", refactor_t.id),
                DEFAULT_WORKSPACE,
                prefix_t.id
            ],
        )
        .unwrap();
        restore_paused_blocked_ticket(c, DEFAULT_WORKSPACE, &refactor_t.id, &prefix_t.id, now + 7)
            .unwrap();
        let prefix_after = get_ticket(c, DEFAULT_WORKSPACE, &prefix_t.id)
            .unwrap()
            .unwrap();
        assert_eq!(prefix_after.state, "blocked");

        (feature_t.id, refactor_t.id, legacy_t.id, prefix_t.id)
    });

    // Completing the refactor ticket restores the paused feature ticket back to claimed.
    with_conn(&db, |c| {
        for (idx, next) in [
            TicketState::InProgress,
            TicketState::Review,
            TicketState::Done,
        ]
        .into_iter()
        .enumerate()
        {
            transition(
                c,
                DEFAULT_WORKSPACE,
                &refactor_id,
                next,
                Actor::Agent,
                Some("agent-1"),
                "step",
                now + 10 + idx as i64,
            )
            .unwrap();
        }
        let resumed = get_ticket(c, DEFAULT_WORKSPACE, &feature_id)
            .unwrap()
            .unwrap();
        assert_eq!(resumed.state, "claimed");
        assert!(resumed.pending_reason.is_empty());
        assert_eq!(
            get_ticket(c, DEFAULT_WORKSPACE, &legacy_id)
                .unwrap()
                .unwrap()
                .state,
            "open"
        );
        assert_eq!(
            get_ticket(c, DEFAULT_WORKSPACE, &prefix_guard_id)
                .unwrap()
                .unwrap()
                .state,
            "blocked"
        );
    });
}

#[test]
fn t_d40_3_cross_type_overlap_and_same_type_duplicate_resolved() {
    let (_dir, db, now) = setup();
    let sess1 = "sess-d40-3-s1";
    let sess2 = "sess-d40-3-s2";

    // 1. Active `refactor` ticket blocks overlapping `bugfix` request on create & approve,
    // while allowing disjoint symbols; an active `feature` ticket does NOT block `bugfix`.
    let active_refactor_id = with_conn(&db, |c| {
        let feat = create_ticket_with_manifest(
            c,
            DEFAULT_WORKSPACE,
            "Active feature on feat.rs",
            "",
            Some(TicketCategory::Feature),
            r#"[{"op":"update","path":"src/feat.rs","symbol":"f"}]"#,
            r#"[".knowledges/plan.md"]"#,
            None,
            now,
        )
        .unwrap();
        try_claim_with_session(
            c,
            DEFAULT_WORKSPACE,
            &feat.id,
            "a1",
            Some(sess1),
            now + 1,
            60_000,
        )
        .unwrap();

        let ref_t = create_ticket_with_manifest(
            c,
            DEFAULT_WORKSPACE,
            "Active refactor on overlap.rs",
            "",
            Some(TicketCategory::Refactor),
            r#"[{"op":"update","path":"src/overlap.rs","symbol":"sym_a"}]"#,
            r#"[".knowledges/plan.md"]"#,
            None,
            now + 2,
        )
        .unwrap();
        try_claim_with_session(
            c,
            DEFAULT_WORKSPACE,
            &ref_t.id,
            "a1",
            Some(sess1),
            now + 3,
            60_000,
        )
        .unwrap();

        // Overlapping symbol and whole-file request are both rejected against active refactor.
        for bad_files in [
            r#"[{"op":"update","path":"src/overlap.rs","symbol":"sym_a"}]"#,
            r#"[{"op":"update","path":"src/overlap.rs"}]"#,
        ] {
            let err = create_ticket_request(
                c,
                DEFAULT_WORKSPACE,
                &TicketRequestInput {
                    title: "Overlapping bugfix",
                    description: "",
                    ticket_type: TicketCategory::Bugfix,
                    reason: "hits active refactor",
                    evidence: "",
                    urgency: RequestUrgency::Normal,
                    creator_session_id: sess2,
                    blocked_ticket_id: None,
                    files_json: bad_files,
                    knowledge_refs_json: r#"[".knowledges/plan.md"]"#,
                },
                now + 4,
            )
            .unwrap_err();
            assert!(
                matches!(err, TicketError::DuplicateActiveBugfix { ref existing_ticket_id, .. } if existing_ticket_id == &ref_t.id),
                "unexpected error: {err:?}"
            );
        }

        // Disjoint symbol in same file and request overlapping only an active `feature` succeed.
        let disjoint = create_ticket_request(
            c,
            DEFAULT_WORKSPACE,
            &TicketRequestInput {
                title: "Disjoint bugfix",
                description: "",
                ticket_type: TicketCategory::Bugfix,
                reason: "sym_b is separate",
                evidence: "",
                urgency: RequestUrgency::Normal,
                creator_session_id: sess2,
                blocked_ticket_id: None,
                files_json: r#"[{"op":"update","path":"src/overlap.rs","symbol":"sym_b"}]"#,
                knowledge_refs_json: r#"[".knowledges/plan.md"]"#,
            },
            now + 5,
        )
        .unwrap();
        assert_eq!(disjoint.state, "requested");

        // Revising files at approve time to overlap active refactor MUST fail closed.
        let app_err = approve_ticket_request(
            c,
            DEFAULT_WORKSPACE,
            &disjoint.id,
            false,
            Some(r#"[{"op":"update","path":"src/overlap.rs","symbol":"sym_a"}]"#),
            None,
            "user",
            Some("lead"),
            now + 6,
        )
        .unwrap_err();
        assert!(
            matches!(app_err, TicketError::DuplicateActiveBugfix { ref existing_ticket_id, .. } if existing_ticket_id == &ref_t.id),
            "unexpected approve error: {app_err:?}"
        );

        let on_feat = create_ticket_request(
            c,
            DEFAULT_WORKSPACE,
            &TicketRequestInput {
                title: "Bugfix on feature file",
                description: "",
                ticket_type: TicketCategory::Bugfix,
                reason: "feature must not block bugfix",
                evidence: "",
                urgency: RequestUrgency::Normal,
                creator_session_id: sess2,
                blocked_ticket_id: None,
                files_json: r#"[{"op":"update","path":"src/feat.rs","symbol":"f"}]"#,
                knowledge_refs_json: r#"[".knowledges/plan.md"]"#,
            },
            now + 7,
        )
        .unwrap();
        assert_eq!(on_feat.state, "requested");

        ref_t.id
    });

    // 2. Completing a `bugfix` closes only overlapping `bugfix` requests (NOT `refactor`),
    //    and completing a `refactor` closes only overlapping `refactor` requests (NOT `bugfix`).
    with_conn(&db, |c| {
        // Move active refactor to done after cleaning up its overlap conflict first:
        transition(
            c,
            DEFAULT_WORKSPACE,
            &active_refactor_id,
            TicketState::Open,
            Actor::Agent,
            Some("a1"),
            "release",
            now + 8,
        )
        .unwrap();
        transition(
            c,
            DEFAULT_WORKSPACE,
            &active_refactor_id,
            TicketState::Cancelled,
            Actor::User,
            Some("lead"),
            "cleanup",
            now + 9,
        )
        .unwrap();

        let make_requested = |id: &str, ttype: &str, path: &str| {
            c.execute(
                "INSERT INTO tickets (id, workspace_id, title, description, state, pending_reason,
                     created_by_session_id, request_urgency, ticket_type, files_json,
                     knowledge_refs_json, created_at, updated_at)
                 VALUES (?1, ?2, ?3, '', 'requested', '', ?4, 'normal', ?5, ?6, '[\".knowledges/plan.md\"]', ?7, ?7)",
                params![
                    id,
                    DEFAULT_WORKSPACE,
                    format!("Req {id}"),
                    sess2,
                    ttype,
                    format!(r#"[{{"op":"update","path":"{path}"}}]"#),
                    now + 10
                ],
            )
            .unwrap();
        };

        // Case A: completed `feature` closes neither.
        make_requested("req_feat_bug", "bugfix", "src/feat_done.rs");
        make_requested("req_feat_ref", "refactor", "src/feat_done.rs");
        let feat_done = create_ticket_with_manifest(
            c,
            DEFAULT_WORKSPACE,
            "Feature done",
            "",
            Some(TicketCategory::Feature),
            r#"[{"op":"update","path":"src/feat_done.rs"}]"#,
            r#"[".knowledges/plan.md"]"#,
            None,
            now + 11,
        )
        .unwrap();
        try_claim_with_session(
            c,
            DEFAULT_WORKSPACE,
            &feat_done.id,
            "a1",
            Some(sess1),
            now + 12,
            60_000,
        )
        .unwrap();
        crate::edit_provenance::record_entry(
            c,
            DEFAULT_WORKSPACE,
            &feat_done.id,
            "a1",
            "src/feat_done.rs",
            "published",
            "h0",
            "h1",
            "old",
            "@@ -1 +1 @@",
            now + 13,
        )
        .unwrap();
        for (i, st) in [
            TicketState::InProgress,
            TicketState::Review,
            TicketState::Done,
        ]
        .into_iter()
        .enumerate()
        {
            transition(
                c,
                DEFAULT_WORKSPACE,
                &feat_done.id,
                st,
                Actor::Agent,
                Some("a1"),
                "step",
                now + 14 + i as i64,
            )
            .unwrap();
        }
        assert_eq!(
            get_ticket(c, DEFAULT_WORKSPACE, "req_feat_bug")
                .unwrap()
                .unwrap()
                .state,
            "requested"
        );
        assert_eq!(
            get_ticket(c, DEFAULT_WORKSPACE, "req_feat_ref")
                .unwrap()
                .unwrap()
                .state,
            "requested"
        );

        // Case B: completed `bugfix` closes `req_b_bug` only; `req_b_ref` stays `requested`.
        make_requested("req_b_bug", "bugfix", "src/iso_bug.rs");
        make_requested("req_b_ref", "refactor", "src/iso_bug.rs");
        let bug_done = create_ticket_with_manifest(
            c,
            DEFAULT_WORKSPACE,
            "Bugfix done",
            "",
            Some(TicketCategory::Bugfix),
            r#"[{"op":"update","path":"src/iso_bug.rs"}]"#,
            r#"[".knowledges/plan.md"]"#,
            None,
            now + 20,
        )
        .unwrap();
        try_claim_with_session(
            c,
            DEFAULT_WORKSPACE,
            &bug_done.id,
            "a1",
            Some(sess1),
            now + 21,
            60_000,
        )
        .unwrap();
        crate::edit_provenance::record_entry(
            c,
            DEFAULT_WORKSPACE,
            &bug_done.id,
            "a1",
            "src/iso_bug.rs",
            "published",
            "h0",
            "h1",
            "old",
            "@@ -1 +1 @@",
            now + 22,
        )
        .unwrap();
        for (i, st) in [
            TicketState::InProgress,
            TicketState::Review,
            TicketState::Done,
        ]
        .into_iter()
        .enumerate()
        {
            transition(
                c,
                DEFAULT_WORKSPACE,
                &bug_done.id,
                st,
                Actor::Agent,
                Some("a1"),
                "step",
                now + 23 + i as i64,
            )
            .unwrap();
        }
        let b_bug = get_ticket(c, DEFAULT_WORKSPACE, "req_b_bug")
            .unwrap()
            .unwrap();
        assert_eq!(b_bug.state, "cancelled");
        assert_eq!(b_bug.pending_reason, "duplicate_resolved");
        assert_eq!(
            get_ticket(c, DEFAULT_WORKSPACE, "req_b_ref")
                .unwrap()
                .unwrap()
                .state,
            "requested"
        );
        let b_notice: String = c
            .query_row(
                "SELECT message FROM ticket_notices WHERE workspace_id = ?1 AND ticket_id = 'req_b_bug' ORDER BY created_at DESC, rowid DESC LIMIT 1",
                params![DEFAULT_WORKSPACE],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            b_notice,
            format!(
                "duplicate_resolved: covered by completed bugfix ticket {}",
                bug_done.id
            )
        );
        let b_audit: String = c
            .query_row(
                "SELECT metadata_json FROM audit_log WHERE workspace_id = ?1 AND target_id = 'req_b_bug' AND action = 'ticket.duplicate_resolved' ORDER BY created_at DESC, rowid DESC LIMIT 1",
                params![DEFAULT_WORKSPACE],
                |r| r.get(0),
            )
            .unwrap();
        let b_meta: serde_json::Value = serde_json::from_str(&b_audit).unwrap();
        assert_eq!(b_meta["ticket_type"], "bugfix");

        // Case C: completed `refactor` closes `req_r_ref` only; `req_r_bug` stays `requested`.
        make_requested("req_r_bug", "bugfix", "src/iso_ref.rs");
        make_requested("req_r_ref", "refactor", "src/iso_ref.rs");
        let ref_done = create_ticket_with_manifest(
            c,
            DEFAULT_WORKSPACE,
            "Refactor done",
            "",
            Some(TicketCategory::Refactor),
            r#"[{"op":"update","path":"src/iso_ref.rs"}]"#,
            r#"[".knowledges/plan.md"]"#,
            None,
            now + 30,
        )
        .unwrap();
        try_claim_with_session(
            c,
            DEFAULT_WORKSPACE,
            &ref_done.id,
            "a1",
            Some(sess1),
            now + 31,
            60_000,
        )
        .unwrap();
        crate::edit_provenance::record_entry(
            c,
            DEFAULT_WORKSPACE,
            &ref_done.id,
            "a1",
            "src/iso_ref.rs",
            "published",
            "h0",
            "h1",
            "old",
            "@@ -1 +1 @@",
            now + 32,
        )
        .unwrap();
        for (i, st) in [
            TicketState::InProgress,
            TicketState::Review,
            TicketState::Done,
        ]
        .into_iter()
        .enumerate()
        {
            transition(
                c,
                DEFAULT_WORKSPACE,
                &ref_done.id,
                st,
                Actor::Agent,
                Some("a1"),
                "step",
                now + 33 + i as i64,
            )
            .unwrap();
        }
        let r_ref = get_ticket(c, DEFAULT_WORKSPACE, "req_r_ref")
            .unwrap()
            .unwrap();
        assert_eq!(r_ref.state, "cancelled");
        assert_eq!(r_ref.pending_reason, "duplicate_resolved");
        assert_eq!(
            get_ticket(c, DEFAULT_WORKSPACE, "req_r_bug")
                .unwrap()
                .unwrap()
                .state,
            "requested"
        );
        let r_notice: String = c
            .query_row(
                "SELECT message FROM ticket_notices WHERE workspace_id = ?1 AND ticket_id = 'req_r_ref' ORDER BY created_at DESC, rowid DESC LIMIT 1",
                params![DEFAULT_WORKSPACE],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            r_notice,
            format!(
                "duplicate_resolved: covered by completed refactor ticket {}",
                ref_done.id
            )
        );
        let r_audit: String = c
            .query_row(
                "SELECT metadata_json FROM audit_log WHERE workspace_id = ?1 AND target_id = 'req_r_ref' AND action = 'ticket.duplicate_resolved' ORDER BY created_at DESC, rowid DESC LIMIT 1",
                params![DEFAULT_WORKSPACE],
                |r| r.get(0),
            )
            .unwrap();
        let r_meta: serde_json::Value = serde_json::from_str(&r_audit).unwrap();
        assert_eq!(r_meta["ticket_type"], "refactor");
    });
}

#[test]
fn t_d40_4_refactor_request_topology_escalation_guard_and_lead_approval_check() {
    let (_dir, db, now) = setup();
    let sess = "sess-d40-4-s1";

    with_conn(&db, |c| {
        // Feature type is rejected.
        let feat_err = create_ticket_request(
            c,
            DEFAULT_WORKSPACE,
            &TicketRequestInput {
                title: "Not allowed",
                description: "",
                ticket_type: TicketCategory::Feature,
                reason: "bypass",
                evidence: "",
                urgency: RequestUrgency::Normal,
                creator_session_id: sess,
                blocked_ticket_id: None,
                files_json: r#"[{"op":"create","path":"src/new.rs"}]"#,
                knowledge_refs_json: r#"[".knowledges/plan.md"]"#,
            },
            now,
        )
        .unwrap_err();
        assert!(matches!(feat_err, TicketError::InvalidRequest(_)));

        // Emergency refactor rejects cross-crate create and delete.
        for bad_files in [
            r#"[{"op":"update","path":"crates/a/src/foo.rs"},{"op":"create","path":"crates/b/src/bar.rs"}]"#,
            r#"[{"op":"update","path":"src/foo.rs"},{"op":"create","path":"src/foo_h.rs"},{"op":"delete","path":"src/old.rs"}]"#,
        ] {
            let err = create_ticket_request(
                c,
                DEFAULT_WORKSPACE,
                &TicketRequestInput {
                    title: "Bad emergency refactor",
                    description: "",
                    ticket_type: TicketCategory::Refactor,
                    reason: "split",
                    evidence: "",
                    urgency: RequestUrgency::Emergency,
                    creator_session_id: sess,
                    blocked_ticket_id: None,
                    files_json: bad_files,
                    knowledge_refs_json: r#"[".knowledges/plan.md"]"#,
                },
                now + 1,
            )
            .unwrap_err();
            assert!(matches!(err, TicketError::InvalidRequest(_)));
        }

        // Normal refactor allows broader structure (awaits Lead review).
        let normal_ref = create_ticket_request(
            c,
            DEFAULT_WORKSPACE,
            &TicketRequestInput {
                title: "Broad normal refactor",
                description: "",
                ticket_type: TicketCategory::Refactor,
                reason: "reorg",
                evidence: "",
                urgency: RequestUrgency::Normal,
                creator_session_id: sess,
                blocked_ticket_id: None,
                files_json: r#"[{"op":"update","path":"crates/a/src/foo.rs"},{"op":"create","path":"crates/b/src/bar.rs"}]"#,
                knowledge_refs_json: r#"[".knowledges/plan.md"]"#,
            },
            now + 2,
        )
        .unwrap();
        assert_eq!(normal_ref.ticket_type.as_deref(), Some("refactor"));
        assert_eq!(normal_ref.emergency_at, None);

        // Valid emergency refactor request passes and stores refactor metadata.
        let emg_ok = create_ticket_request(
            c,
            DEFAULT_WORKSPACE,
            &TicketRequestInput {
                title: "Valid emergency refactor",
                description: "",
                ticket_type: TicketCategory::Refactor,
                reason: "split god file",
                evidence: "srp_file_size_advisory",
                urgency: RequestUrgency::Emergency,
                creator_session_id: sess,
                blocked_ticket_id: None,
                files_json: r#"[{"op":"update","path":"src/foo.rs"},{"op":"create","path":"src/foo_helpers.rs"}]"#,
                knowledge_refs_json: r#"[".knowledges/plan.md"]"#,
            },
            now + 3,
        )
        .unwrap();
        assert_eq!(emg_ok.ticket_type.as_deref(), Some("refactor"));
        assert!(
            !is_auto_escalated_without_lead_approval(c, DEFAULT_WORKSPACE, &emg_ok.id).unwrap()
        );

        // Defense-in-depth: row tampered in DB with cross-crate target is NOT auto-escalated.
        let emg_tampered = create_ticket_request(
            c,
            DEFAULT_WORKSPACE,
            &TicketRequestInput {
                title: "Tampered refactor",
                description: "",
                ticket_type: TicketCategory::Refactor,
                reason: "split",
                evidence: "",
                urgency: RequestUrgency::Emergency,
                creator_session_id: sess,
                blocked_ticket_id: None,
                files_json: r#"[{"op":"update","path":"src/bar.rs"},{"op":"create","path":"src/bar_helpers.rs"}]"#,
                knowledge_refs_json: r#"[".knowledges/plan.md"]"#,
            },
            now + 4,
        )
        .unwrap();
        c.execute(
            "UPDATE tickets SET files_json = ?1 WHERE workspace_id = ?2 AND id = ?3",
            params![
                r#"[{"op":"update","path":"crates/a/src/bar.rs"},{"op":"create","path":"crates/b/src/bar.rs"}]"#,
                DEFAULT_WORKSPACE,
                emg_tampered.id
            ],
        )
        .unwrap();

        let esc = escalate_due_emergency_requests(c, now + 4 + EMERGENCY_REVIEW_WINDOW_MS).unwrap();
        assert_eq!(esc.len(), 1);
        assert_eq!(esc[0].1, emg_ok.id);

        let t_ok = get_ticket(c, DEFAULT_WORKSPACE, &emg_ok.id)
            .unwrap()
            .unwrap();
        assert_eq!(t_ok.state, "emergency");
        assert!(is_auto_escalated_without_lead_approval(c, DEFAULT_WORKSPACE, &emg_ok.id).unwrap());

        let t_tamp = get_ticket(c, DEFAULT_WORKSPACE, &emg_tampered.id)
            .unwrap()
            .unwrap();
        assert_eq!(t_tamp.state, "requested");
        assert_eq!(t_tamp.emergency_at, None);
        assert!(
            !is_auto_escalated_without_lead_approval(c, DEFAULT_WORKSPACE, &emg_tampered.id)
                .unwrap()
        );

        let blocked_audit: i64 = c
            .query_row(
                "SELECT COUNT(*) FROM audit_log
                 WHERE workspace_id = ?1 AND target_id = ?2 AND action = 'ticket.emergency_escalation_blocked'",
                params![DEFAULT_WORKSPACE, emg_tampered.id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(blocked_audit, 1);

        // Explicit Lead approval after auto-escalation clears the strict flag.
        approve_ticket_request(
            c,
            DEFAULT_WORKSPACE,
            &emg_ok.id,
            false,
            None,
            None,
            "user",
            Some("lead"),
            now + 5 + EMERGENCY_REVIEW_WINDOW_MS,
        )
        .unwrap();
        assert!(
            !is_auto_escalated_without_lead_approval(c, DEFAULT_WORKSPACE, &emg_ok.id).unwrap()
        );
    });
}

#[test]
fn t_d40_6_forbids_nested_refactor_split() {
    let (_dir, db, now) = setup();
    let sess = "sess-d40-6";

    with_conn(&db, |c| {
        let feat = create_ticket_with_manifest(
            c,
            DEFAULT_WORKSPACE,
            "Top-level feature",
            "",
            Some(TicketCategory::Feature),
            r#"[{"op":"update","path":"src/main_feat.rs"}]"#,
            r#"[".knowledges/plan.md"]"#,
            None,
            now,
        )
        .unwrap();

        let ref_parent = create_ticket_request(
            c,
            DEFAULT_WORKSPACE,
            &TicketRequestInput {
                title: "Depth-1 refactor",
                description: "",
                ticket_type: TicketCategory::Refactor,
                reason: "split oversized file",
                evidence: "",
                urgency: RequestUrgency::Normal,
                creator_session_id: sess,
                blocked_ticket_id: Some(&feat.id),
                files_json: r#"[{"op":"update","path":"src/main_feat.rs"},{"op":"create","path":"src/main_feat_sub.rs"}]"#,
                knowledge_refs_json: r#"[".knowledges/plan.md"]"#,
            },
            now + 1,
        )
        .unwrap();

        let bug_child = create_ticket_request(
            c,
            DEFAULT_WORKSPACE,
            &TicketRequestInput {
                title: "Child bugfix",
                description: "",
                ticket_type: TicketCategory::Bugfix,
                reason: "edge bug",
                evidence: "",
                urgency: RequestUrgency::Normal,
                creator_session_id: sess,
                blocked_ticket_id: Some(&feat.id),
                files_json: r#"[{"op":"update","path":"src/other_bug.rs"}]"#,
                knowledge_refs_json: r#"[".knowledges/plan.md"]"#,
            },
            now + 2,
        )
        .unwrap();

        let ref_standalone = create_ticket_with_manifest(
            c,
            DEFAULT_WORKSPACE,
            "Standalone refactor",
            "",
            Some(TicketCategory::Refactor),
            r#"[{"op":"update","path":"src/legacy.rs"}]"#,
            r#"[".knowledges/plan.md"]"#,
            None,
            now + 3,
        )
        .unwrap();

        // Missing blocked_ticket_id is rejected explicitly.
        let missing_err = create_ticket_request(
            c,
            DEFAULT_WORKSPACE,
            &TicketRequestInput {
                title: "Missing parent",
                description: "",
                ticket_type: TicketCategory::Refactor,
                reason: "split",
                evidence: "",
                urgency: RequestUrgency::Normal,
                creator_session_id: sess,
                blocked_ticket_id: Some("t_missing"),
                files_json: r#"[{"op":"update","path":"src/a.rs"},{"op":"create","path":"src/a_sub.rs"}]"#,
                knowledge_refs_json: r#"[".knowledges/plan.md"]"#,
            },
            now + 4,
        )
        .unwrap_err();
        assert!(
            matches!(missing_err, TicketError::InvalidRequest(ref m) if m.contains("not found"))
        );

        // Nested refactor on another refactor (with or without blocked_ticket_id) or on a child ticket is forbidden.
        for (parent_id, target_json) in [
            (
                ref_parent.id.as_str(),
                r#"[{"op":"update","path":"src/main_feat_sub.rs"},{"op":"create","path":"src/main_feat_sub2.rs"}]"#,
            ),
            (
                ref_standalone.id.as_str(),
                r#"[{"op":"update","path":"src/legacy.rs"},{"op":"create","path":"src/legacy_sub.rs"}]"#,
            ),
            (
                bug_child.id.as_str(),
                r#"[{"op":"update","path":"src/other_bug.rs"},{"op":"create","path":"src/other_bug_sub.rs"}]"#,
            ),
        ] {
            let err = create_ticket_request(
                c,
                DEFAULT_WORKSPACE,
                &TicketRequestInput {
                    title: "Nested split",
                    description: "",
                    ticket_type: TicketCategory::Refactor,
                    reason: "split again",
                    evidence: "",
                    urgency: RequestUrgency::Emergency,
                    creator_session_id: sess,
                    blocked_ticket_id: Some(parent_id),
                    files_json: target_json,
                    knowledge_refs_json: r#"[".knowledges/plan.md"]"#,
                },
                now + 5,
            )
            .unwrap_err();
            assert!(
                matches!(err, TicketError::InvalidRequest(ref m) if m.contains("nested refactor split is forbidden")),
                "expected nested refactor rejection for parent {parent_id}, got {err:?}"
            );
        }
    });
}

#[test]
fn t_d40_7_deferred_scope_apply_only_on_verified_split_done() {
    let (_dir, db, now) = setup();
    let sess = "sess-d40-7";
    let refs = r#"[".knowledges/plan.md"]"#;

    with_conn(&db, |c| {
        let count_audit = |tid: &str, action: &str| -> i64 {
            c.query_row(
                "SELECT COUNT(*) FROM audit_log
                 WHERE workspace_id = ?1 AND target_id = ?2 AND action = ?3",
                params![DEFAULT_WORKSPACE, tid, action],
                |r| r.get(0),
            )
            .unwrap()
        };
        let files_of = |tid: &str| {
            get_ticket(c, DEFAULT_WORKSPACE, tid)
                .unwrap()
                .unwrap()
                .files_json
        };
        let request_split = |title: &str, blocked: &str, src: &str, created: &str, at: i64| {
            create_ticket_request(
                c,
                DEFAULT_WORKSPACE,
                &TicketRequestInput {
                    title,
                    description: "",
                    ticket_type: TicketCategory::Refactor,
                    reason: "split oversized file",
                    evidence: "",
                    urgency: RequestUrgency::Normal,
                    creator_session_id: sess,
                    blocked_ticket_id: Some(blocked),
                    files_json: &format!(
                        r#"[{{"op":"update","path":"{src}"}},{{"op":"create","path":"{created}"}}]"#
                    ),
                    knowledge_refs_json: refs,
                },
                at,
            )
            .unwrap()
        };
        let approve = |tid: &str, at: i64| {
            approve_ticket_request(
                c,
                DEFAULT_WORKSPACE,
                tid,
                false,
                None,
                None,
                "user",
                Some("lead"),
                at,
            )
            .unwrap();
        };

        // 1. Cancelled split: request, approval, claim, and cancellation never touch A.files_json.
        let a1 = create_ticket_with_manifest(
            c,
            DEFAULT_WORKSPACE,
            "Feature A1",
            "",
            Some(TicketCategory::Feature),
            r#"[{"op":"update","path":"src/foo.rs"}]"#,
            refs,
            None,
            now,
        )
        .unwrap();
        try_claim_with_session(
            c,
            DEFAULT_WORKSPACE,
            &a1.id,
            "agent-1",
            Some(sess),
            now + 1,
            60_000,
        )
        .unwrap()
        .unwrap();
        let a1_files = files_of(&a1.id);
        let b1 = request_split(
            "Split foo",
            &a1.id,
            "src/foo.rs",
            "src/foo_helpers.rs",
            now + 2,
        );
        assert_eq!(files_of(&a1.id), a1_files);
        approve(&b1.id, now + 3);
        assert_eq!(files_of(&a1.id), a1_files);
        try_claim_with_session(
            c,
            DEFAULT_WORKSPACE,
            &b1.id,
            "agent-1",
            Some(sess),
            now + 4,
            60_000,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            get_ticket(c, DEFAULT_WORKSPACE, &a1.id)
                .unwrap()
                .unwrap()
                .state,
            "blocked"
        );
        transition(
            c,
            DEFAULT_WORKSPACE,
            &b1.id,
            TicketState::Cancelled,
            Actor::Agent,
            Some("agent-1"),
            "abort split",
            now + 5,
        )
        .unwrap();
        let a1_after = get_ticket(c, DEFAULT_WORKSPACE, &a1.id).unwrap().unwrap();
        assert_eq!(a1_after.files_json, a1_files);
        assert_eq!(a1_after.state, "claimed");
        assert_eq!(count_audit(&a1.id, "ticket.blocked_scope_expanded"), 0);
        assert_eq!(
            count_audit(&a1.id, "ticket.blocked_scope_expansion_skipped"),
            0
        );

        // 2. Split completed without verified applied edits: A.files_json stays intact (skipped + audited).
        let a2 = create_ticket_with_manifest(
            c,
            DEFAULT_WORKSPACE,
            "Feature A2",
            "",
            Some(TicketCategory::Feature),
            r#"[{"op":"update","path":"src/bar.rs"}]"#,
            refs,
            None,
            now + 10,
        )
        .unwrap();
        try_claim_with_session(
            c,
            DEFAULT_WORKSPACE,
            &a2.id,
            "agent-1",
            Some(sess),
            now + 11,
            60_000,
        )
        .unwrap()
        .unwrap();
        let a2_files = files_of(&a2.id);
        let b2 = request_split(
            "Split bar",
            &a2.id,
            "src/bar.rs",
            "src/bar_helpers.rs",
            now + 12,
        );
        approve(&b2.id, now + 13);
        try_claim_with_session(
            c,
            DEFAULT_WORKSPACE,
            &b2.id,
            "agent-1",
            Some(sess),
            now + 14,
            60_000,
        )
        .unwrap()
        .unwrap();
        for (idx, next) in [
            TicketState::InProgress,
            TicketState::Review,
            TicketState::Done,
        ]
        .into_iter()
        .enumerate()
        {
            transition(
                c,
                DEFAULT_WORKSPACE,
                &b2.id,
                next,
                Actor::Agent,
                Some("agent-1"),
                "step",
                now + 15 + idx as i64,
            )
            .unwrap();
        }
        let a2_after = get_ticket(c, DEFAULT_WORKSPACE, &a2.id).unwrap().unwrap();
        assert_eq!(a2_after.files_json, a2_files);
        assert_eq!(a2_after.state, "claimed");
        assert_eq!(count_audit(&a2.id, "ticket.blocked_scope_expanded"), 0);
        assert_eq!(
            count_audit(&a2.id, "ticket.blocked_scope_expansion_skipped"),
            1
        );

        // 3. Split completed with verified applied edits: A.files_json is widened atomically on
        //    `B -> Done` and the restored claim holds locks on the widened manifest.
        let a3 = create_ticket_with_manifest(
            c,
            DEFAULT_WORKSPACE,
            "Feature A3",
            "",
            Some(TicketCategory::Feature),
            r#"[{"op":"update","path":"src/baz.rs"}]"#,
            refs,
            None,
            now + 20,
        )
        .unwrap();
        try_claim_with_session(
            c,
            DEFAULT_WORKSPACE,
            &a3.id,
            "agent-1",
            Some(sess),
            now + 21,
            60_000,
        )
        .unwrap()
        .unwrap();
        let b3 = request_split(
            "Split baz",
            &a3.id,
            "src/baz.rs",
            "src/baz_helpers.rs",
            now + 22,
        );
        approve(&b3.id, now + 23);
        try_claim_with_session(
            c,
            DEFAULT_WORKSPACE,
            &b3.id,
            "agent-1",
            Some(sess),
            now + 24,
            60_000,
        )
        .unwrap()
        .unwrap();
        crate::edit_provenance::record_entry(
            c,
            DEFAULT_WORKSPACE,
            &b3.id,
            "agent-1",
            "src/baz_helpers.rs",
            "published",
            "",
            "h1",
            "",
            "@@ -0,0 +1,1 @@",
            now + 25,
        )
        .unwrap();
        for (idx, next) in [
            TicketState::InProgress,
            TicketState::Review,
            TicketState::Done,
        ]
        .into_iter()
        .enumerate()
        {
            transition(
                c,
                DEFAULT_WORKSPACE,
                &b3.id,
                next,
                Actor::Agent,
                Some("agent-1"),
                "step",
                now + 26 + idx as i64,
            )
            .unwrap();
        }
        let a3_after = get_ticket(c, DEFAULT_WORKSPACE, &a3.id).unwrap().unwrap();
        assert_eq!(a3_after.state, "claimed");
        assert_eq!(
            parse_ticket_files_strict(&a3_after.files_json).unwrap(),
            vec![
                FileTarget {
                    op: mcp_studio_core::tickets::FileOp::Update,
                    path: "src/baz.rs".into(),
                    symbol: None
                },
                FileTarget {
                    op: mcp_studio_core::tickets::FileOp::Update,
                    path: "src/baz_helpers.rs".into(),
                    symbol: None
                },
            ]
        );
        let a3_locks: Vec<String> = c
            .prepare("SELECT path FROM ticket_locks WHERE workspace_id = ?1 AND ticket_id = ?2 ORDER BY path")
            .unwrap()
            .query_map(params![DEFAULT_WORKSPACE, a3.id], |r| r.get(0))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(a3_locks, vec!["src/baz.rs", "src/baz_helpers.rs"]);
        let b3_locks: i64 = c
            .query_row(
                "SELECT COUNT(*) FROM ticket_locks WHERE workspace_id = ?1 AND ticket_id = ?2",
                params![DEFAULT_WORKSPACE, b3.id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            b3_locks, 0,
            "completed split releases its locks in the handoff"
        );
        assert_eq!(count_audit(&a3.id, "ticket.blocked_scope_expanded"), 1);
        assert_eq!(
            count_audit(&a3.id, "ticket.blocked_scope_expansion_skipped"),
            0
        );
        let expand_meta: String = c
            .query_row(
                "SELECT metadata_json FROM audit_log
                 WHERE workspace_id = ?1 AND target_id = ?2 AND action = 'ticket.blocked_scope_expanded'",
                params![DEFAULT_WORKSPACE, a3.id],
                |r| r.get(0),
            )
            .unwrap();
        let meta: serde_json::Value = serde_json::from_str(&expand_meta).unwrap();
        assert_eq!(meta["split_ticket_id"], b3.id);
        assert_eq!(
            meta["additions"],
            serde_json::json!([{ "op": "update", "path": "src/baz_helpers.rs" }])
        );
    });
}

#[test]
fn t_d40_8_split_file_locks_foreign_lock_guard_and_priority_handoff() {
    let (_dir, db, now) = setup();
    let owner = "sess-d40-8-owner";
    let other = "sess-d40-8-other";
    let refs = r#"[".knowledges/plan.md"]"#;

    with_conn(&db, |c| {
        // 1. Symbol-scoped split source files are rejected at request time and on Lead revision.
        let symbol_sources = r#"[{"op":"update","path":"src/foo.rs","symbol":"run"},{"op":"create","path":"src/foo_helpers.rs"}]"#;
        let err_create = create_ticket_request(
            c,
            DEFAULT_WORKSPACE,
            &TicketRequestInput {
                title: "Symbol-locked split",
                description: "",
                ticket_type: TicketCategory::Refactor,
                reason: "split",
                evidence: "",
                urgency: RequestUrgency::Normal,
                creator_session_id: owner,
                blocked_ticket_id: None,
                files_json: symbol_sources,
                knowledge_refs_json: refs,
            },
            now,
        )
        .unwrap_err();
        assert!(
            matches!(err_create, TicketError::InvalidRequest(ref m) if m.contains("file-level lock")),
            "unexpected error: {err_create:?}"
        );

        let split = create_ticket_request(
            c,
            DEFAULT_WORKSPACE,
            &TicketRequestInput {
                title: "File-locked split",
                description: "",
                ticket_type: TicketCategory::Refactor,
                reason: "split",
                evidence: "",
                urgency: RequestUrgency::Normal,
                creator_session_id: owner,
                blocked_ticket_id: None,
                files_json: r#"[{"op":"update","path":"src/foo.rs"},{"op":"create","path":"src/foo_helpers.rs"}]"#,
                knowledge_refs_json: refs,
            },
            now + 1,
        )
        .unwrap();
        let err_approve = approve_ticket_request(
            c,
            DEFAULT_WORKSPACE,
            &split.id,
            false,
            Some(symbol_sources),
            None,
            "user",
            Some("lead"),
            now + 2,
        )
        .unwrap_err();
        assert!(
            matches!(err_approve, TicketError::InvalidRequest(ref m) if m.contains("file-level lock"))
        );
        let err_corrupt = approve_ticket_request(
            c,
            DEFAULT_WORKSPACE,
            &split.id,
            false,
            Some("{not-valid-json"),
            None,
            "user",
            Some("lead"),
            now + 2,
        )
        .unwrap_err();
        assert!(
            matches!(err_corrupt, TicketError::Db(DbError::Sql(ref m)) if m.contains("corrupt files_json")),
            "unexpected error: {err_corrupt:?}"
        );
        assert_eq!(
            get_ticket(c, DEFAULT_WORKSPACE, &split.id)
                .unwrap()
                .unwrap()
                .state,
            "requested"
        );

        // 2. Claim-time defense-in-depth: a tampered split manifest with a symbol lock is rejected
        //    before the blocked ticket is paused.
        let blocked = create_ticket_with_manifest(
            c,
            DEFAULT_WORKSPACE,
            "Blocked feature",
            "",
            Some(TicketCategory::Feature),
            r#"[{"op":"update","path":"src/foo.rs"}]"#,
            refs,
            None,
            now + 3,
        )
        .unwrap();
        try_claim_with_session(
            c,
            DEFAULT_WORKSPACE,
            &blocked.id,
            "agent-1",
            Some(owner),
            now + 4,
            60_000,
        )
        .unwrap()
        .unwrap();
        approve_ticket_request(
            c,
            DEFAULT_WORKSPACE,
            &split.id,
            false,
            None,
            None,
            "user",
            Some("lead"),
            now + 5,
        )
        .unwrap();
        c.execute(
            "UPDATE tickets SET blocked_ticket_id = ?1, files_json = ?2 WHERE workspace_id = ?3 AND id = ?4",
            params![blocked.id, symbol_sources, DEFAULT_WORKSPACE, split.id],
        )
        .unwrap();
        let err_claim = try_claim_with_session(
            c,
            DEFAULT_WORKSPACE,
            &split.id,
            "agent-1",
            Some(owner),
            now + 6,
            60_000,
        )
        .unwrap_err();
        assert!(
            matches!(err_claim, TicketError::InvalidRequest(ref m) if m.contains("file-level lock"))
        );
        assert_eq!(
            get_ticket(c, DEFAULT_WORKSPACE, &blocked.id)
                .unwrap()
                .unwrap()
                .state,
            "claimed"
        );

        // 3a. Submitting an emergency refactor split while another session ALREADY holds a lock
        //     force-downgrades urgency to `normal` without consuming the emergency quota.
        let holder = create_ticket_with_manifest(
            c,
            DEFAULT_WORKSPACE,
            "Other session work",
            "",
            Some(TicketCategory::Feature),
            r#"[{"op":"update","path":"src/bar.rs"}]"#,
            refs,
            None,
            now + 10,
        )
        .unwrap();
        try_claim_with_session(
            c,
            DEFAULT_WORKSPACE,
            &holder.id,
            "agent-2",
            Some(other),
            now + 11,
            60_000,
        )
        .unwrap()
        .unwrap();
        let downgraded = create_ticket_request(
            c,
            DEFAULT_WORKSPACE,
            &TicketRequestInput {
                title: "Emergency split bar",
                description: "",
                ticket_type: TicketCategory::Refactor,
                reason: "split",
                evidence: "",
                urgency: RequestUrgency::Emergency,
                creator_session_id: owner,
                blocked_ticket_id: None,
                files_json: r#"[{"op":"update","path":"src/bar.rs"},{"op":"create","path":"src/bar_helpers.rs"}]"#,
                knowledge_refs_json: refs,
            },
            now + 12,
        )
        .unwrap();
        assert_eq!(downgraded.request_urgency, "normal");
        assert_eq!(downgraded.emergency_at, None);
        assert_eq!(
            count_active_emergency_for_session(c, DEFAULT_WORKSPACE, owner).unwrap(),
            0
        );
        assert_eq!(
            count_active_emergency_refactor_for_session(c, DEFAULT_WORKSPACE, owner).unwrap(),
            0
        );
        let downgrade_meta: String = c
            .query_row(
                "SELECT metadata_json FROM audit_log
                 WHERE workspace_id = ?1 AND target_id = ?2 AND action = 'ticket.emergency_downgraded_foreign_lock'",
                params![DEFAULT_WORKSPACE, downgraded.id],
                |r| r.get(0),
            )
            .unwrap();
        let d_meta: serde_json::Value = serde_json::from_str(&downgrade_meta).unwrap();
        assert!(
            d_meta["reason"]
                .as_str()
                .unwrap()
                .contains(&format!("locked by ticket '{}'", holder.id)),
            "unexpected downgrade reason: {d_meta}"
        );

        // 3b. If another session grabs a lock AFTER request submission during the review window,
        //     auto-escalation is still blocked as defense-in-depth.
        let emg = create_ticket_request(
            c,
            DEFAULT_WORKSPACE,
            &TicketRequestInput {
                title: "Emergency split baz",
                description: "",
                ticket_type: TicketCategory::Refactor,
                reason: "split",
                evidence: "",
                urgency: RequestUrgency::Emergency,
                creator_session_id: owner,
                blocked_ticket_id: None,
                files_json: r#"[{"op":"update","path":"src/baz.rs"},{"op":"create","path":"src/baz_helpers.rs"}]"#,
                knowledge_refs_json: refs,
            },
            now + 13,
        )
        .unwrap();
        assert_eq!(emg.request_urgency, "emergency");
        assert!(emg.emergency_at.is_some());
        let holder_baz = create_ticket_with_manifest(
            c,
            DEFAULT_WORKSPACE,
            "Other session grabs baz",
            "",
            Some(TicketCategory::Feature),
            r#"[{"op":"update","path":"src/baz.rs"}]"#,
            refs,
            None,
            now + 14,
        )
        .unwrap();
        try_claim_with_session(
            c,
            DEFAULT_WORKSPACE,
            &holder_baz.id,
            "agent-2",
            Some(other),
            now + 15,
            60_000,
        )
        .unwrap()
        .unwrap();
        let escalated =
            escalate_due_emergency_requests(c, now + 13 + EMERGENCY_REVIEW_WINDOW_MS).unwrap();
        assert!(escalated.is_empty());
        let emg_after = get_ticket(c, DEFAULT_WORKSPACE, &emg.id).unwrap().unwrap();
        assert_eq!(emg_after.state, "requested");
        assert_eq!(emg_after.emergency_at, None);
        let block_meta: String = c
            .query_row(
                "SELECT metadata_json FROM audit_log
                 WHERE workspace_id = ?1 AND target_id = ?2 AND action = 'ticket.emergency_escalation_blocked'",
                params![DEFAULT_WORKSPACE, emg.id],
                |r| r.get(0),
            )
            .unwrap();
        let meta: serde_json::Value = serde_json::from_str(&block_meta).unwrap();
        assert!(
            meta["reason"]
                .as_str()
                .unwrap()
                .contains(&format!("locked by ticket '{}'", holder_baz.id)),
            "unexpected reason: {meta}"
        );
        for (idx, next) in [
            TicketState::InProgress,
            TicketState::Review,
            TicketState::Done,
        ]
        .into_iter()
        .enumerate()
        {
            transition(
                c,
                DEFAULT_WORKSPACE,
                &holder_baz.id,
                next,
                Actor::Agent,
                Some("agent-2"),
                "step",
                now + 16 + idx as i64,
            )
            .unwrap();
        }

        // ... but locks held by the requester's own session are not foreign (D40 self-pause handles them).
        for (idx, next) in [
            TicketState::InProgress,
            TicketState::Review,
            TicketState::Done,
        ]
        .into_iter()
        .enumerate()
        {
            transition(
                c,
                DEFAULT_WORKSPACE,
                &holder.id,
                next,
                Actor::Agent,
                Some("agent-2"),
                "step",
                now + 20 + idx as i64,
            )
            .unwrap();
        }
        let own_holder = create_ticket_with_manifest(
            c,
            DEFAULT_WORKSPACE,
            "Owner session work",
            "",
            Some(TicketCategory::Feature),
            r#"[{"op":"update","path":"src/qux.rs"}]"#,
            refs,
            None,
            now + 30,
        )
        .unwrap();
        try_claim_with_session(
            c,
            DEFAULT_WORKSPACE,
            &own_holder.id,
            "agent-1",
            Some(owner),
            now + 31,
            60_000,
        )
        .unwrap()
        .unwrap();
        let emg_own = create_ticket_request(
            c,
            DEFAULT_WORKSPACE,
            &TicketRequestInput {
                title: "Emergency split qux (own lock)",
                description: "",
                ticket_type: TicketCategory::Refactor,
                reason: "split",
                evidence: "",
                urgency: RequestUrgency::Emergency,
                creator_session_id: owner,
                blocked_ticket_id: None,
                files_json: r#"[{"op":"update","path":"src/qux.rs"},{"op":"create","path":"src/qux_helpers.rs"}]"#,
                knowledge_refs_json: refs,
            },
            now + 32,
        )
        .unwrap();
        let escalated_own =
            escalate_due_emergency_requests(c, now + 32 + EMERGENCY_REVIEW_WINDOW_MS).unwrap();
        assert_eq!(escalated_own.len(), 1);
        assert_eq!(escalated_own[0].1, emg_own.id);

        // 4. Lock handoff fallback: the paused owner loses one target lock to another session, so the
        //    restored ticket falls back to `open` steered to the owner via `priority_session_id`.
        let a4 = create_ticket_with_manifest(
            c,
            DEFAULT_WORKSPACE,
            "Feature with two files",
            "",
            Some(TicketCategory::Feature),
            r#"[{"op":"update","path":"src/alpha.rs"},{"op":"update","path":"src/delta.rs"}]"#,
            refs,
            None,
            now + 40,
        )
        .unwrap();
        try_claim_with_session(
            c,
            DEFAULT_WORKSPACE,
            &a4.id,
            "agent-1",
            Some(owner),
            now + 41,
            60_000,
        )
        .unwrap()
        .unwrap();
        let b4 = create_ticket_request(
            c,
            DEFAULT_WORKSPACE,
            &TicketRequestInput {
                title: "Split alpha",
                description: "",
                ticket_type: TicketCategory::Refactor,
                reason: "split",
                evidence: "",
                urgency: RequestUrgency::Normal,
                creator_session_id: owner,
                blocked_ticket_id: Some(&a4.id),
                files_json: r#"[{"op":"update","path":"src/alpha.rs"},{"op":"create","path":"src/alpha_helpers.rs"}]"#,
                knowledge_refs_json: refs,
            },
            now + 42,
        )
        .unwrap();
        approve_ticket_request(
            c,
            DEFAULT_WORKSPACE,
            &b4.id,
            false,
            None,
            None,
            "user",
            Some("lead"),
            now + 43,
        )
        .unwrap();
        try_claim_with_session(
            c,
            DEFAULT_WORKSPACE,
            &b4.id,
            "agent-1",
            Some(owner),
            now + 44,
            60_000,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            get_ticket(c, DEFAULT_WORKSPACE, &a4.id)
                .unwrap()
                .unwrap()
                .state,
            "blocked"
        );
        let thief = create_ticket_with_manifest(
            c,
            DEFAULT_WORKSPACE,
            "Other session grabs delta",
            "",
            Some(TicketCategory::Feature),
            r#"[{"op":"update","path":"src/delta.rs"}]"#,
            refs,
            None,
            now + 45,
        )
        .unwrap();
        try_claim_with_session(
            c,
            DEFAULT_WORKSPACE,
            &thief.id,
            "agent-2",
            Some(other),
            now + 46,
            60_000,
        )
        .unwrap()
        .unwrap();
        crate::edit_provenance::record_entry(
            c,
            DEFAULT_WORKSPACE,
            &b4.id,
            "agent-1",
            "src/alpha_helpers.rs",
            "published",
            "",
            "h1",
            "",
            "@@ -0,0 +1,1 @@",
            now + 47,
        )
        .unwrap();
        for (idx, next) in [
            TicketState::InProgress,
            TicketState::Review,
            TicketState::Done,
        ]
        .into_iter()
        .enumerate()
        {
            transition(
                c,
                DEFAULT_WORKSPACE,
                &b4.id,
                next,
                Actor::Agent,
                Some("agent-1"),
                "step",
                now + 48 + idx as i64,
            )
            .unwrap();
        }
        let a4_after = get_ticket(c, DEFAULT_WORKSPACE, &a4.id).unwrap().unwrap();
        assert_eq!(a4_after.state, "open");
        assert!(a4_after.owner_agent.is_none());
        assert!(a4_after.mcp_session_id.is_none());
        assert_eq!(a4_after.priority_session_id.as_deref(), Some(owner));
        assert_eq!(
            parse_ticket_files_strict(&a4_after.files_json)
                .unwrap()
                .len(),
            3,
            "widened manifest still applies when the lock handoff falls back to open"
        );
        let a4_locks: i64 = c
            .query_row(
                "SELECT COUNT(*) FROM ticket_locks WHERE workspace_id = ?1 AND ticket_id = ?2",
                params![DEFAULT_WORKSPACE, a4.id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(a4_locks, 0, "partial locks are released on fallback");
        let err_theft = try_claim_with_session(
            c,
            DEFAULT_WORKSPACE,
            &a4.id,
            "agent-2",
            Some(other),
            now + 60,
            60_000,
        )
        .unwrap_err();
        assert!(matches!(err_theft, TicketError::CreatorOwnershipLocked(_)));
        // The steering only reserves the ticket; the stolen lock still applies until released.
        let err_locked = try_claim_with_session(
            c,
            DEFAULT_WORKSPACE,
            &a4.id,
            "agent-1",
            Some(owner),
            now + 60,
            60_000,
        )
        .unwrap_err();
        assert!(matches!(err_locked, TicketError::Duplicate(_)));
        for (idx, next) in [
            TicketState::InProgress,
            TicketState::Review,
            TicketState::Done,
        ]
        .into_iter()
        .enumerate()
        {
            transition(
                c,
                DEFAULT_WORKSPACE,
                &thief.id,
                next,
                Actor::Agent,
                Some("agent-2"),
                "step",
                now + 62 + idx as i64,
            )
            .unwrap();
        }
        let reclaimed = try_claim_with_session(
            c,
            DEFAULT_WORKSPACE,
            &a4.id,
            "agent-1",
            Some(owner),
            now + 70,
            60_000,
        )
        .unwrap()
        .unwrap();
        assert_eq!(reclaimed.state, "claimed");
        assert!(reclaimed.priority_session_id.is_none());
    });
}

#[test]
fn t_d40_9_emergency_refactor_sub_quota_stays_within_global_ceiling() {
    let (_dir, db, now) = setup();
    let owner = "sess-d40-9-owner";
    let other = "sess-d40-9-other";
    let refs = r#"[".knowledges/plan.md"]"#;

    with_conn(&db, |c| {
        let create_split = |c: &Connection,
                            title: &str,
                            sess: &str,
                            urgency: RequestUrgency,
                            idx: u32,
                            ts: i64| {
            let files = format!(
                r#"[{{"op":"update","path":"src/split_{idx}.rs"}},{{"op":"create","path":"src/split_{idx}_helpers.rs"}}]"#
            );
            create_ticket_request(
                c,
                DEFAULT_WORKSPACE,
                &TicketRequestInput {
                    title,
                    description: "",
                    ticket_type: TicketCategory::Refactor,
                    reason: "split",
                    evidence: "",
                    urgency,
                    creator_session_id: sess,
                    blocked_ticket_id: None,
                    files_json: &files,
                    knowledge_refs_json: refs,
                },
                ts,
            )
        };
        let create_bug = |c: &Connection, idx: u32, ts: i64| {
            let files = format!(r#"[{{"op":"update","path":"src/bug_{idx}.rs"}}]"#);
            create_ticket_request(
                c,
                DEFAULT_WORKSPACE,
                &TicketRequestInput {
                    title: &format!("Emergency bug {idx}"),
                    description: "",
                    ticket_type: TicketCategory::Bugfix,
                    reason: "hotfix",
                    evidence: "",
                    urgency: RequestUrgency::Emergency,
                    creator_session_id: owner,
                    blocked_ticket_id: None,
                    files_json: &files,
                    knowledge_refs_json: refs,
                },
                ts,
            )
        };

        // 1. Two active emergency refactor requests per session are allowed; the 3rd is rejected
        //    by the refactor sub-quota even though the global ceiling (5) is not reached.
        let mut refactor_ids = Vec::new();
        for i in 0..2u32 {
            let t = create_split(
                c,
                &format!("Emergency split {i}"),
                owner,
                RequestUrgency::Emergency,
                i,
                now + i as i64,
            )
            .unwrap();
            refactor_ids.push(t.id);
        }
        assert_eq!(
            count_active_emergency_refactor_for_session(c, DEFAULT_WORKSPACE, owner).unwrap(),
            MAX_ACTIVE_EMERGENCY_REFACTOR_PER_SESSION
        );
        let sub_err = create_split(
            c,
            "Emergency split 2",
            owner,
            RequestUrgency::Emergency,
            2,
            now + 3,
        )
        .unwrap_err();
        assert!(
            matches!(
                sub_err,
                TicketError::EmergencyRefactorQuotaExceeded { active: 2, max: 2 }
            ),
            "unexpected error: {sub_err:?}"
        );

        // 2. Normal-urgency refactor requests stay unlimited and do not consume the sub-quota.
        let normal =
            create_split(c, "Normal split", owner, RequestUrgency::Normal, 9, now + 4).unwrap();
        assert_eq!(normal.state, "requested");
        assert_eq!(
            count_active_emergency_refactor_for_session(c, DEFAULT_WORKSPACE, owner).unwrap(),
            2
        );

        // 3. Global emergency ceiling 5 still governs mixed types: 2 refactor + 3 bugfix = 5.
        let mut bugfix_ids = Vec::new();
        for i in 0..3u32 {
            let t = create_bug(c, i, now + 5 + i as i64).unwrap();
            bugfix_ids.push(t.id);
        }
        assert_eq!(
            count_active_emergency_for_session(c, DEFAULT_WORKSPACE, owner).unwrap(),
            5
        );
        let global_err = create_bug(c, 3, now + 10).unwrap_err();
        assert!(
            matches!(
                global_err,
                TicketError::EmergencyQuotaExceeded { active: 5, max: 5 }
            ),
            "unexpected error: {global_err:?}"
        );

        // 4. Sub-quota is per creator session.
        for i in 0..2u32 {
            create_split(
                c,
                &format!("Other session split {i}"),
                other,
                RequestUrgency::Emergency,
                20 + i,
                now + 11 + i as i64,
            )
            .unwrap();
        }
        let other_err = create_split(
            c,
            "Other session split 3",
            other,
            RequestUrgency::Emergency,
            22,
            now + 14,
        )
        .unwrap_err();
        assert!(matches!(
            other_err,
            TicketError::EmergencyRefactorQuotaExceeded { active: 2, max: 2 }
        ));

        // 5. Approving a refactor releases its active emergency slot; once global slack exists the
        //    sub-quota is enforced again at 2.
        approve_ticket_request(
            c,
            DEFAULT_WORKSPACE,
            &refactor_ids[0],
            false,
            None,
            None,
            "user",
            Some("lead"),
            now + 15,
        )
        .unwrap();
        assert_eq!(
            count_active_emergency_refactor_for_session(c, DEFAULT_WORKSPACE, owner).unwrap(),
            1
        );
        let replacement = create_split(
            c,
            "Emergency split replacement",
            owner,
            RequestUrgency::Emergency,
            2,
            now + 16,
        )
        .unwrap();
        assert_eq!(replacement.state, "requested");
        assert_eq!(
            count_active_emergency_refactor_for_session(c, DEFAULT_WORKSPACE, owner).unwrap(),
            2
        );
        approve_ticket_request(
            c,
            DEFAULT_WORKSPACE,
            &bugfix_ids[0],
            false,
            None,
            None,
            "user",
            Some("lead"),
            now + 17,
        )
        .unwrap();
        assert_eq!(
            count_active_emergency_for_session(c, DEFAULT_WORKSPACE, owner).unwrap(),
            4
        );
        let again_err = create_split(
            c,
            "Emergency split over limit",
            owner,
            RequestUrgency::Emergency,
            4,
            now + 18,
        )
        .unwrap_err();
        assert!(matches!(
            again_err,
            TicketError::EmergencyRefactorQuotaExceeded { active: 2, max: 2 }
        ));
    });
}

#[test]
fn t_44_4_freeze_parity_review_protects_janitor_and_blocks_ai_self_resume() {
    let (_dir, db, now) = setup();
    with_conn(&db, |c| {
        let sid = "11111111-2222-4333-8444-555555555555";
        crate::mcp_sessions::upsert_session(
            c,
            DEFAULT_WORKSPACE,
            sid,
            crate::mcp_sessions::SOURCE_BODY_UUID,
            Some("worker"),
            "2025-03-26",
            1_000,
            now,
        )
        .unwrap();

        // Ticket with a short `expires_at` so janitor would purge it if unprotected.
        let t = create_ticket_with_manifest(
            c,
            DEFAULT_WORKSPACE,
            "Narrow public function visibility",
            "Test parity pending freeze",
            Some(TicketCategory::Refactor),
            r#"[{"op":"update","path":"src/lib.rs"}]"#,
            r#"[".knowledges/plan.md"]"#,
            Some(now + 500),
            now,
        )
        .unwrap();
        try_claim_with_session(
            c,
            DEFAULT_WORKSPACE,
            &t.id,
            "worker",
            Some(sid),
            now,
            60_000,
        )
        .unwrap()
        .expect("claim succeeds");

        let payload = serde_json::json!({
            "kind": "commit_parity_review_request",
            "bundle_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "comment": "Narrow public function visibility after moving entrypoint to facade",
            "missing": [{"symbol": "alpha", "path": "src/lib.rs"}],
            "split_map": [],
            "parity_explanations": [{"symbol": "alpha", "reason": "moved behind facade"}],
        })
        .to_string();

        let (frozen, note_id, audit_id) = freeze_ticket_for_parity_review(
            c,
            DEFAULT_WORKSPACE,
            &t.id,
            "worker",
            &payload,
            now + 10,
        )
        .unwrap();
        assert_eq!(frozen.state, "pending");
        assert_eq!(
            frozen.pending_reason,
            mcp_studio_core::tickets::PENDING_REASON_PARITY_REVIEW
        );
        assert!(frozen.claim_expires_at.is_none());
        assert_eq!(frozen.owner_agent.as_deref(), Some("worker"));
        assert_eq!(frozen.mcp_session_id.as_deref(), Some(sid));
        assert!(note_id.starts_with("tn_"));
        assert!(audit_id.starts_with("a_"));

        // Structured payload persisted in `ticket_notes` (pre-acked so `_operator_notes` stays clean)
        // and in `audit_log` (`commit_parity.review_requested`).
        let notes = list_ticket_notes(c, DEFAULT_WORKSPACE, &t.id).unwrap();
        assert_eq!(notes.len(), 1);
        assert_eq!(notes[0].author, PARITY_REVIEW_NOTE_AUTHOR);
        assert!(notes[0].acked_at.is_some());
        let parsed_note: serde_json::Value = serde_json::from_str(&notes[0].note).unwrap();
        assert_eq!(
            parsed_note["bundle_sha256"],
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        );
        let pending_notes =
            pending_ticket_notes(c, DEFAULT_WORKSPACE, std::slice::from_ref(&t.id)).unwrap();
        assert!(
            pending_notes.is_empty(),
            "system parity request note must not spam _operator_notes"
        );

        // AI cannot self-resume via `resume_pending_ticket_with_session` or `transition`.
        let resume_err = resume_pending_ticket_with_session(
            c,
            DEFAULT_WORKSPACE,
            &t.id,
            "worker",
            Some(sid),
            60_000,
            now + 20,
        )
        .unwrap_err();
        assert!(matches!(resume_err, TicketError::Frozen(_)));

        let trans_err = transition(
            c,
            DEFAULT_WORKSPACE,
            &t.id,
            TicketState::Claimed,
            Actor::Agent,
            Some("worker"),
            "try bypass",
            now + 25,
        )
        .unwrap_err();
        assert!(matches!(trans_err, TicketError::Frozen(_)));

        // Advance past BOTH ticket `expires_at` (now + 500) AND idle session TTL (now + 1_000).
        let later = now + 5_000;
        let (_exp_sess, reopened) = crate::mcp_sessions::expire_idle_sessions(c, later).unwrap();
        assert!(
            !reopened.iter().any(|(_, tid)| tid == &t.id),
            "idle session expiry must not reopen parity-review pending ticket"
        );
        let (_rel, deleted) = janitor_run(c, later).unwrap();
        assert_eq!(
            deleted, 0,
            "janitor expires_at must not purge parity-review pending ticket"
        );

        let still = get_ticket(c, DEFAULT_WORKSPACE, &t.id).unwrap().unwrap();
        assert_eq!(still.state, "pending");
        assert_eq!(
            still.pending_reason,
            mcp_studio_core::tickets::PENDING_REASON_PARITY_REVIEW
        );
        // Governance catch-up replay sees `ticket.parity_review_requested` with matching `audit_id`.
        let gov_events = crate::disputes::list_governance_events(
            c,
            Some(DEFAULT_WORKSPACE),
            Some(now),
            None,
            20,
        )
        .unwrap();
        assert!(
            gov_events
                .iter()
                .any(|e| e.id == audit_id && e.event == "ticket.parity_review_requested"),
            "governance events must include ticket.parity_review_requested"
        );
    });
}

#[test]
fn t_perf_2_3_atomic_tool_call_queue_savepoints_roll_back() {
    let (_dir, db, now) = setup();
    let mk_call = |id: &str, idem: Option<&str>| ToolCall {
        id: id.into(),
        workspace_id: DEFAULT_WORKSPACE.into(),
        ticket_id: None,
        agent_id: Some("agent-tx".into()),
        tool_name: "workflow.status".into(),
        state: "queued".into(),
        idempotency_key: idem.map(str::to_string),
        deadline_at: Some(now + 60_000),
        created_at: now,
        started_at: None,
        finished_at: None,
        error_code: None,
    };
    fn mk_dq<'a>(id: &'a str, idem: Option<&'a str>, now: i64) -> crate::queue::NewDurableJob<'a> {
        crate::queue::NewDurableJob {
            id,
            workspace_id: DEFAULT_WORKSPACE,
            idempotency_key: idem,
            tool_name: "workflow.status",
            agent_id: "agent-tx",
            session_id: None,
            ticket_id: None,
            is_idempotent: true,
            payload_json: "{}",
            max_attempts: 3,
            now,
        }
    }

    with_conn(&db, |c| {
        // 1. Happy path: enqueue -> running -> succeeded/completed and failed/failed.
        let c1 = mk_call("tc_ok_1", Some("idem-ok-1"));
        enqueue_tool_call_atomic(c, &c1, &mk_dq("tc_ok_1", Some("idem-ok-1"), now)).unwrap();
        assert!(mark_tool_call_running_atomic(c, "tc_ok_1", now + 10).unwrap());
        assert!(finish_tool_call_atomic(c, "tc_ok_1", "succeeded", None, None, now + 20).unwrap());

        let (tc1_state, tc1_started, tc1_finished): (String, Option<i64>, Option<i64>) = c
            .query_row(
                "SELECT state, started_at, finished_at FROM tool_calls WHERE id = 'tc_ok_1'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(tc1_state, "succeeded");
        assert_eq!(tc1_started, Some(now + 10));
        assert_eq!(tc1_finished, Some(now + 20));
        let dq1 = crate::queue::get_job(c, "tc_ok_1").unwrap().unwrap();
        assert_eq!(dq1.state, "completed");
        assert_eq!(dq1.attempt_count, 1);

        let c2 = mk_call("tc_fail_1", None);
        enqueue_tool_call_atomic(c, &c2, &mk_dq("tc_fail_1", None, now)).unwrap();
        assert!(mark_tool_call_running_atomic(c, "tc_fail_1", now + 11).unwrap());
        assert!(
            finish_tool_call_atomic(
                c,
                "tc_fail_1",
                "failed",
                Some("boom"),
                Some("boom"),
                now + 21
            )
            .unwrap()
        );
        let (tc2_state, tc2_err): (String, Option<String>) = c
            .query_row(
                "SELECT state, error_code FROM tool_calls WHERE id = 'tc_fail_1'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(tc2_state, "failed");
        assert_eq!(tc2_err.as_deref(), Some("boom"));
        let dq2 = crate::queue::get_job(c, "tc_fail_1").unwrap().unwrap();
        assert_eq!(dq2.state, "failed");
        assert_eq!(dq2.last_error.as_deref(), Some("boom"));

        // 2. Duplicate tool_calls key returns ToolCall(Duplicate(_)) specifically.
        let dup_call = mk_call("tc_dup", Some("idem-ok-1"));
        let dup_err =
            enqueue_tool_call_atomic(c, &dup_call, &mk_dq("tc_dup", Some("idem-ok-1"), now))
                .unwrap_err();
        assert!(matches!(
            dup_err,
            ToolCallTxError::ToolCall(TicketError::Duplicate(_))
        ));
        assert!(crate::queue::get_job(c, "tc_dup").unwrap().is_none());

        // 3. Queue insert failure rolls back tool_calls and is tagged ToolCallTxError::Queue.
        c.execute_batch(
            "CREATE TRIGGER tr_fail_dq_ins BEFORE INSERT ON durable_queue_jobs
             BEGIN SELECT RAISE(ABORT, 'injected queue insert failure'); END;",
        )
        .unwrap();
        let c_rb = mk_call("tc_rb_enq", Some("idem-rb-1"));
        let q_err = enqueue_tool_call_atomic(c, &c_rb, &mk_dq("tc_rb_enq", Some("idem-rb-1"), now))
            .unwrap_err();
        assert!(matches!(q_err, ToolCallTxError::Queue(_)), "got {q_err:?}");
        let count_rb: i64 = c
            .query_row(
                "SELECT COUNT(*) FROM tool_calls WHERE id = 'tc_rb_enq'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(count_rb, 0);
        c.execute_batch("DROP TRIGGER tr_fail_dq_ins;").unwrap();

        // 4. Queue update failures roll back running and terminal tool_calls transitions.
        let c_u = mk_call("tc_rb_upd", None);
        enqueue_tool_call_atomic(c, &c_u, &mk_dq("tc_rb_upd", None, now)).unwrap();
        c.execute_batch(
            "CREATE TRIGGER tr_fail_dq_upd BEFORE UPDATE ON durable_queue_jobs
             BEGIN SELECT RAISE(ABORT, 'injected queue update failure'); END;",
        )
        .unwrap();
        let run_err = mark_tool_call_running_atomic(c, "tc_rb_upd", now + 50).unwrap_err();
        assert!(
            matches!(run_err, ToolCallTxError::Queue(_)),
            "got {run_err:?}"
        );
        let fin_ok_err =
            finish_tool_call_atomic(c, "tc_rb_upd", "succeeded", None, None, now + 60).unwrap_err();
        assert!(
            matches!(fin_ok_err, ToolCallTxError::Queue(_)),
            "got {fin_ok_err:?}"
        );
        let fin_fail_err =
            finish_tool_call_atomic(c, "tc_rb_upd", "failed", Some("e"), Some("e"), now + 70)
                .unwrap_err();
        assert!(
            matches!(fin_fail_err, ToolCallTxError::Queue(_)),
            "got {fin_fail_err:?}"
        );

        let (state_after, started_after, finished_after, err_after): (
            String,
            Option<i64>,
            Option<i64>,
            Option<String>,
        ) = c
            .query_row(
                "SELECT state, started_at, finished_at, error_code FROM tool_calls WHERE id = 'tc_rb_upd'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .unwrap();
        assert_eq!(state_after, "queued");
        assert_eq!(started_after, None);
        assert_eq!(finished_after, None);
        assert_eq!(err_after, None);
        c.execute_batch("DROP TRIGGER tr_fail_dq_upd;").unwrap();
    });
}
