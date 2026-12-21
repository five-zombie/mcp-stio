use super::*;
use crate::capability::{record_knowledge_read, set_session_manifest, set_workspace_policy};
use crate::db::{Db, migrate, seed_dev_workspace};
use crate::edit_provenance::record_entry_with_session;
use crate::mcp_sessions::{
    BODY_UUID_SESSION_IDLE_MS, SOURCE_BODY_UUID, set_ticket_create_delegate, upsert_session,
};
use crate::reputation::{get_reputation, record_reputation_outcome};
use crate::tickets::{
    DEFAULT_WORKSPACE, TicketError, create_ticket_with_manifest_and_requirements,
    extend_ticket_claim, get_ticket, janitor_run_with_events, transition,
    try_claim_with_capability,
};
use crate::workspaces::{NewWorkspace, create as create_workspace};
use mcp_studio_core::capability::{
    CostClass, ModelManifestEntry, ModelPrivacy, ReasoningEffort, TicketRequirements,
    WorkspaceCapabilityPolicy,
};
use mcp_studio_core::reputation::{ModelReputationKey, ReputationOutcome};
use mcp_studio_core::tickets::{Actor, TicketState};

fn setup() -> (std::path::PathBuf, Db, i64) {
    let dir = std::env::temp_dir().join(format!(
        "mcp-studio-disp-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let db_path = dir.join("disp.db");
    let db = Db::open(&db_path).unwrap();
    migrate(&db, &db_path, &dir.join("backups"), 1_797_200_000_000).unwrap();
    seed_dev_workspace(db.conn()).unwrap();
    (dir, db, 1_797_200_000_000)
}

fn setup_session(conn: &Connection, ws: &str, sid: &str, is_lead: bool, rep_ok: u64, now: i64) {
    upsert_session(
        conn,
        ws,
        sid,
        SOURCE_BODY_UUID,
        Some(sid),
        "2025-06-18",
        BODY_UUID_SESSION_IDLE_MS,
        now,
    )
    .unwrap();
    if is_lead {
        set_ticket_create_delegate(conn, ws, sid, true, "user", Some("op"), now)
            .unwrap()
            .unwrap();
    }
    let fam = format!("fam-{sid}");
    set_session_manifest(
        conn,
        ws,
        sid,
        &[ModelManifestEntry {
            model_entry_key: format!("google/{fam}@high"),
            model_name: fam.clone(),
            provider: "google".into(),
            family: fam.clone(),
            version: "1".into(),
            effort: ReasoningEffort::High,
            raw_effort: String::new(),
            context_window: 128_000,
            cost_class: CostClass::Medium,
            privacy: ModelPrivacy::Cloud,
            endpoint_hint: String::new(),
            credential_tag: String::new(),
            verified_on_prem: false,
        }],
        None,
        "oauth",
        Some(sid),
        now,
    )
    .unwrap();
    let key = ModelReputationKey {
        provider: "google".into(),
        family: fam,
        version: "1".into(),
        effort: ReasoningEffort::High,
    };
    for i in 0..rep_ok {
        record_reputation_outcome(conn, ws, &key, ReputationOutcome::Completed, now + i as i64)
            .unwrap();
    }
    record_knowledge_read(conn, ws, sid, ".knowledges/spec.md", "sha-spec", now).unwrap();
}

#[test]
fn open_freezes_only_subject_ticket_enforces_evidence_author_exclusion_and_supermajority() {
    let (dir, db, now) = setup();
    let conn = db.conn();
    std::fs::create_dir_all(dir.join(".knowledges")).unwrap();
    let spec_lines = (1..=14)
        .map(|n| format!("Line {n}: keyring rotation invariant"))
        .collect::<Vec<_>>()
        .join("\n");
    std::fs::write(dir.join(".knowledges/spec.md"), spec_lines).unwrap();
    conn.execute(
        "UPDATE workspaces SET project_dir = ?1 WHERE id = ?2",
        params![dir.to_string_lossy().into_owned(), DEFAULT_WORKSPACE],
    )
    .unwrap();

    set_workspace_policy(
        conn,
        DEFAULT_WORKSPACE,
        &WorkspaceCapabilityPolicy {
            dispute_voting_window_ms: 10_000,
            dispute_quorum_min_voters: 3,
            disputes_per_wave_cap: 2,
            ..WorkspaceCapabilityPolicy::default()
        },
        "user",
        Some("op"),
        now,
    )
    .unwrap();

    let t_disp = create_ticket_with_manifest_and_requirements(
        conn,
        DEFAULT_WORKSPACE,
        "Disputed hub_rewrap reorder",
        "",
        None,
        r#"[{"op":"update","path":"secret/hub_rewrap.go"}]"#,
        "[]",
        &TicketRequirements::default(),
        None,
        now,
    )
    .unwrap();
    let t_sibling = create_ticket_with_manifest_and_requirements(
        conn,
        DEFAULT_WORKSPACE,
        "Unrelated sibling ticket",
        "",
        None,
        r#"[{"op":"update","path":"src/other.rs"}]"#,
        "[]",
        &TicketRequirements::default(),
        None,
        now,
    )
    .unwrap();

    setup_session(conn, DEFAULT_WORKSPACE, "s-author", false, 5, now);
    setup_session(conn, DEFAULT_WORKSPACE, "s-lead", true, 0, now); // cold start 0.5 * 2.0 = 1.0
    setup_session(conn, DEFAULT_WORKSPACE, "s-w1", false, 5, now); // 1.0 * 1.0 = 1.0
    setup_session(conn, DEFAULT_WORKSPACE, "s-w2", false, 5, now); // 1.0 * 1.0 = 1.0
    setup_session(conn, DEFAULT_WORKSPACE, "s-w3", false, 5, now); // 1.0 * 1.0 = 1.0
    setup_session(conn, DEFAULT_WORKSPACE, "s-bare", false, 5, now);

    // Author claims t_disp and writes edit_provenance.
    let claimed = try_claim_with_capability(
        conn,
        DEFAULT_WORKSPACE,
        &t_disp.id,
        "s-author",
        Some("s-author"),
        None,
        now,
        Some(5_000),
    )
    .unwrap()
    .unwrap();
    let prov_id = record_entry_with_session(
        conn,
        DEFAULT_WORKSPACE,
        &t_disp.id,
        "s-author",
        Some("s-author"),
        claimed.selected_model_key.as_deref(),
        "secret/hub_rewrap.go",
        "published",
        "h0",
        "h1",
        "",
        "",
        now + 1,
    )
    .unwrap();

    // Opening without verified evidence must fail.
    let no_ev = open_dispute(
        conn,
        DEFAULT_WORKSPACE,
        &OpenDisputeInput {
            subject_ticket_id: t_disp.id.clone(),
            opened_by_session_id: "s-w1".into(),
            scope_kind: DisputeScopeKind::TestResult,
            wave_key: Some("wave-1".into()),
            issue_fingerprint: Some("hub-rewrap-order".into()),
            position_a: DisputePosition {
                summary: "Reorder breaks keyring".into(),
                rationale: "unverified".into(),
                evidence_refs: vec!["knowledge:.knowledges/unread.md".into()],
            },
            position_b: None,
        },
        "oauth",
        Some("s-w1"),
        now + 2,
    );
    assert!(matches!(no_ev, Err(DisputeError::EvidenceRequired(_))));

    // Open with verified provenance ref -> freezes ONLY t_disp via claim_hold_at + active_dispute_id.
    let disp = open_dispute(
        conn,
        DEFAULT_WORKSPACE,
        &OpenDisputeInput {
            subject_ticket_id: t_disp.id.clone(),
            opened_by_session_id: "s-w1".into(),
            scope_kind: DisputeScopeKind::TestResult,
            wave_key: Some("wave-1".into()),
            issue_fingerprint: Some("hub-rewrap-order".into()),
            position_a: DisputePosition {
                summary: "Reorder breaks keyring".into(),
                rationale: "confirmed in provenance".into(),
                evidence_refs: vec![format!("provenance:{prov_id}")],
            },
            position_b: Some(DisputePosition {
                summary: "Reorder is safe".into(),
                rationale: "passes smoke test".into(),
                evidence_refs: vec![".knowledges/spec.md".into()],
            }),
        },
        "oauth",
        Some("s-w1"),
        now + 10,
    )
    .unwrap();
    assert_eq!(disp.state, DisputeState::Voting);
    let frozen_t = get_ticket(conn, DEFAULT_WORKSPACE, &t_disp.id)
        .unwrap()
        .unwrap();
    assert_eq!(
        frozen_t.active_dispute_id.as_deref(),
        Some(disp.id.as_str())
    );
    assert_eq!(frozen_t.claim_hold_at, Some(now + 10));

    // Agent cannot transition, extend, or let janitor expire the disputed ticket.
    assert!(matches!(
        transition(
            conn,
            DEFAULT_WORKSPACE,
            &t_disp.id,
            TicketState::InProgress,
            Actor::Agent,
            Some("s-author"),
            "",
            now + 20,
        ),
        Err(TicketError::Frozen(_))
    ));
    assert!(matches!(
        extend_ticket_claim(
            conn,
            DEFAULT_WORKSPACE,
            &t_disp.id,
            "s-author",
            Some("s-author"),
            false,
            60_000,
            now + 20,
        ),
        Err(TicketError::Frozen(_))
    ));
    janitor_run_with_events(conn, now + 9_000).unwrap();
    assert_eq!(
        get_ticket(conn, DEFAULT_WORKSPACE, &t_disp.id)
            .unwrap()
            .unwrap()
            .state,
        "claimed"
    );

    // Sibling ticket continues flowing normally.
    let sib_claim = try_claim_with_capability(
        conn,
        DEFAULT_WORKSPACE,
        &t_sibling.id,
        "s-w2",
        Some("s-w2"),
        None,
        now + 20,
        None,
    )
    .unwrap()
    .unwrap();
    assert_eq!(sib_claim.ticket.state, "claimed");

    // Lead cannot unilaterally override active voting before window closes.
    assert!(matches!(
        resolve_dispute(
            conn,
            DEFAULT_WORKSPACE,
            &disp.id,
            true,
            Some(DisputeResolution::Reject),
            "override early",
            "oauth",
            Some("s-lead"),
            now + 30,
        ),
        Err(DisputeError::VotingWindowNotClosed { .. })
    ));

    // Author vote is recorded with excluded flag and weight 0.
    let (v_auth, _) = cast_vote(
        conn,
        DEFAULT_WORKSPACE,
        &CastVoteInput {
            dispute_id: disp.id.clone(),
            session_key: "s-author".into(),
            vote: VoteChoice::Down,
            rationale: "I wrote it".into(),
            evidence_refs: vec![format!("provenance:{prov_id}")],
        },
        "oauth",
        Some("s-author"),
        now + 40,
    )
    .unwrap();
    assert!(v_auth.author_excluded);
    assert_eq!(v_auth.computed_weight, 0.0);

    // Duplicate vote rejected.
    assert!(matches!(
        cast_vote(
            conn,
            DEFAULT_WORKSPACE,
            &CastVoteInput {
                dispute_id: disp.id.clone(),
                session_key: "s-author".into(),
                vote: VoteChoice::Up,
                rationale: "retry".into(),
                evidence_refs: vec![format!("provenance:{prov_id}")],
            },
            "oauth",
            Some("s-author"),
            now + 41,
        ),
        Err(DisputeError::DuplicateVote)
    ));

    // Bare opinion vote without verified evidence has weight 0.
    let (v_bare, _) = cast_vote(
        conn,
        DEFAULT_WORKSPACE,
        &CastVoteInput {
            dispute_id: disp.id.clone(),
            session_key: "s-bare".into(),
            vote: VoteChoice::Down,
            rationale: "disagree".into(),
            evidence_refs: vec![],
        },
        "oauth",
        Some("s-bare"),
        now + 42,
    )
    .unwrap();
    assert!(!v_bare.author_excluded);
    assert_eq!(v_bare.verified_evidence_count, 0);
    assert_eq!(v_bare.computed_weight, 0.0);

    // Lead votes Down (weight 2.0 * 0.5 = 1.0); 3 proven workers vote Up (3 * 1.0 = 3.0) -> 3/4 = 0.75 >= 2/3.
    let (v_lead, _) = cast_vote(
        conn,
        DEFAULT_WORKSPACE,
        &CastVoteInput {
            dispute_id: disp.id.clone(),
            session_key: "s-lead".into(),
            vote: VoteChoice::Down,
            rationale: "spec says safe".into(),
            evidence_refs: vec!["spec:.knowledges/spec.md:12".into()],
        },
        "oauth",
        Some("s-lead"),
        now + 43,
    )
    .unwrap();
    assert_eq!(v_lead.voter_role, VoterRole::Lead);
    assert!((v_lead.computed_weight - 1.0).abs() < 1e-9);

    for sid in ["s-w1", "s-w2", "s-w3"] {
        cast_vote(
            conn,
            DEFAULT_WORKSPACE,
            &CastVoteInput {
                dispute_id: disp.id.clone(),
                session_key: sid.into(),
                vote: VoteChoice::Up,
                rationale: "reproduced bug".into(),
                evidence_refs: vec![format!("provenance:{prov_id}")],
            },
            "oauth",
            Some(sid),
            now + 44,
        )
        .unwrap();
    }

    // After voting window elapses, evaluate_due_disputes auto-resolves as Approve (final=1) & unfreezes ticket.
    let closed = evaluate_due_disputes(conn, Some(DEFAULT_WORKSPACE), now + 10_010).unwrap();
    assert_eq!(closed.len(), 1);
    assert_eq!(closed[0].dispute.state, DisputeState::Resolved);
    assert_eq!(
        closed[0].dispute.resolution,
        Some(DisputeResolution::Approve)
    );
    assert!(closed[0].dispute.final_flag);
    assert_eq!(closed[0].tally.distinct_binding_voters, 4);
    assert_eq!(closed[0].tally.excluded_author_votes, 1);
    assert_eq!(closed[0].tally.unverified_evidence_votes, 1);

    let author_rep = get_reputation(
        conn,
        DEFAULT_WORKSPACE,
        &ModelReputationKey {
            provider: "google".into(),
            family: "fam-s-author".into(),
            version: "1".into(),
            effort: ReasoningEffort::High,
        },
    )
    .unwrap()
    .unwrap();
    assert_eq!(author_rep.tickets_completed, 5);
    assert_eq!(author_rep.disputes_lost, 1);
    assert!((author_rep.acceptance_rate - (5.0 / 6.0)).abs() < 1e-9);

    let unfrozen = get_ticket(conn, DEFAULT_WORKSPACE, &t_disp.id)
        .unwrap()
        .unwrap();
    assert_eq!(unfrozen.active_dispute_id, None);
    assert_eq!(unfrozen.claim_hold_at, None);
    // Lease shifted forward by freeze duration so worker does not immediately expire.
    assert!(unfrozen.claim_expires_at.unwrap() > now + 10_010);

    // Finality prevents re-disputing the same issue fingerprint.
    assert!(matches!(
        open_dispute(
            conn,
            DEFAULT_WORKSPACE,
            &OpenDisputeInput {
                subject_ticket_id: t_disp.id.clone(),
                opened_by_session_id: "s-lead".into(),
                scope_kind: DisputeScopeKind::TestResult,
                wave_key: Some("wave-1".into()),
                issue_fingerprint: Some("hub-rewrap-order".into()),
                position_a: DisputePosition {
                    summary: "Reopen same issue".into(),
                    rationale: "try again".into(),
                    evidence_refs: vec![".knowledges/spec.md".into()],
                },
                position_b: None,
            },
            "oauth",
            Some("s-lead"),
            now + 10_020,
        ),
        Err(DisputeError::FinalizedIssue { .. })
    ));

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn disagree_and_commit_reopen_wave_cap_escalation_and_d21_isolation() {
    let (dir, db, now) = setup();
    let conn = db.conn();

    let ws2 = create_workspace(
        conn,
        &NewWorkspace {
            slug: format!("ws-disp-iso-{}", std::process::id()),
            title: "Isolated Dispute WS2".into(),
            description: String::new(),
            project_dir: dir.to_string_lossy().into_owned(),
            host: "127.0.0.1".into(),
            preferred_port: None,
            mcp_name: "ws-disp-iso".into(),
            mcp_version: "0.1.0".into(),
            mcp_instructions: String::new(),
            auth_mode: "bearer".into(),
            auto_start: false,
            symbol_source: "treesitter".into(),
            ignored_paths_json: "[]".into(),
        },
        now,
    )
    .unwrap()
    .id;

    set_workspace_policy(
        conn,
        DEFAULT_WORKSPACE,
        &WorkspaceCapabilityPolicy {
            dispute_voting_window_ms: 5_000,
            dispute_quorum_min_voters: 3,
            disputes_per_wave_cap: 2,
            ..WorkspaceCapabilityPolicy::default()
        },
        "user",
        Some("op"),
        now,
    )
    .unwrap();

    let t1 = create_ticket_with_manifest_and_requirements(
        conn,
        DEFAULT_WORKSPACE,
        "Spec dispute",
        "",
        None,
        "[]",
        "[]",
        &TicketRequirements::default(),
        None,
        now,
    )
    .unwrap();

    setup_session(conn, DEFAULT_WORKSPACE, "s-lead", true, 3, now);
    setup_session(conn, DEFAULT_WORKSPACE, "s-worker", false, 3, now);
    record_knowledge_read(
        conn,
        DEFAULT_WORKSPACE,
        "s-worker",
        ".knowledges/spec-v2.md",
        "sha-v2",
        now,
    )
    .unwrap();

    // Open dispute #1 in wave-a.
    let d1 = open_dispute(
        conn,
        DEFAULT_WORKSPACE,
        &OpenDisputeInput {
            subject_ticket_id: t1.id.clone(),
            opened_by_session_id: "s-worker".into(),
            scope_kind: DisputeScopeKind::SpecCompliance,
            wave_key: Some("wave-a".into()),
            issue_fingerprint: Some("api-mismatch".into()),
            position_a: DisputePosition {
                summary: "Mismatch vs spec".into(),
                rationale: "urgent".into(),
                evidence_refs: vec![".knowledges/spec.md".into()],
            },
            position_b: None,
        },
        "oauth",
        Some("s-worker"),
        now + 1,
    )
    .unwrap();

    // Worker cannot call disagree_and_commit; lead can, leaving final = 0 and unfreezing ticket.
    assert!(matches!(
        disagree_and_commit(
            conn,
            DEFAULT_WORKSPACE,
            &d1.id,
            false,
            "hurry",
            "oauth",
            Some("s-worker"),
            now + 2,
        ),
        Err(DisputeError::NotLead(_))
    ));
    let dac = disagree_and_commit(
        conn,
        DEFAULT_WORKSPACE,
        &d1.id,
        true,
        "ship now, re-check after trace",
        "oauth",
        Some("s-lead"),
        now + 3,
    )
    .unwrap();
    assert_eq!(
        dac.dispute.resolution,
        Some(DisputeResolution::DisagreeAndCommit)
    );
    assert!(!dac.dispute.final_flag);
    assert_eq!(
        get_ticket(conn, DEFAULT_WORKSPACE, &t1.id)
            .unwrap()
            .unwrap()
            .active_dispute_id,
        None
    );

    // Reopening with identical evidence is rejected.
    assert!(matches!(
        open_dispute(
            conn,
            DEFAULT_WORKSPACE,
            &OpenDisputeInput {
                subject_ticket_id: t1.id.clone(),
                opened_by_session_id: "s-worker".into(),
                scope_kind: DisputeScopeKind::SpecCompliance,
                wave_key: Some("wave-a".into()),
                issue_fingerprint: Some("api-mismatch".into()),
                position_a: DisputePosition {
                    summary: "Mismatch vs spec".into(),
                    rationale: "same evidence".into(),
                    evidence_refs: vec![".knowledges/spec.md".into()],
                },
                position_b: None,
            },
            "oauth",
            Some("s-worker"),
            now + 4,
        ),
        Err(DisputeError::ReopenRequiresNewEvidence(_))
    ));

    // Reopening with new verified contradicting evidence succeeds (#2 of 2 in wave-a).
    let d2 = open_dispute(
        conn,
        DEFAULT_WORKSPACE,
        &OpenDisputeInput {
            subject_ticket_id: t1.id.clone(),
            opened_by_session_id: "s-worker".into(),
            scope_kind: DisputeScopeKind::SpecCompliance,
            wave_key: Some("wave-a".into()),
            issue_fingerprint: Some("api-mismatch".into()),
            position_a: DisputePosition {
                summary: "Mismatch confirmed in spec v2".into(),
                rationale: "new contradicting evidence".into(),
                evidence_refs: vec![".knowledges/spec-v2.md".into()],
            },
            position_b: None,
        },
        "oauth",
        Some("s-worker"),
        now + 5,
    )
    .unwrap();

    // No quorum after voting window -> escalated_to_human (final=0, ticket stays frozen).
    let esc = evaluate_due_disputes(conn, Some(DEFAULT_WORKSPACE), now + 6_000).unwrap();
    assert_eq!(esc[0].dispute.state, DisputeState::Escalated);
    assert_eq!(
        esc[0].dispute.resolution,
        Some(DisputeResolution::EscalatedToHuman)
    );
    assert_eq!(
        get_ticket(conn, DEFAULT_WORKSPACE, &t1.id)
            .unwrap()
            .unwrap()
            .active_dispute_id
            .as_deref(),
        Some(d2.id.as_str())
    );

    // Lead/human resolves escalated dispute with Split -> final = 1 & unfreezes ticket.
    let split = resolve_dispute(
        conn,
        DEFAULT_WORKSPACE,
        &d2.id,
        true,
        Some(DisputeResolution::Split),
        "split into follow-up ticket",
        "user",
        Some("op"),
        now + 6_010,
    )
    .unwrap();
    assert_eq!(split.dispute.state, DisputeState::Resolved);
    assert_eq!(split.dispute.resolution, Some(DisputeResolution::Split));
    assert!(split.dispute.final_flag);
    assert_eq!(
        get_ticket(conn, DEFAULT_WORKSPACE, &t1.id)
            .unwrap()
            .unwrap()
            .active_dispute_id,
        None
    );

    // Opening #3 dispute in wave-a triggers WaveCapExceeded (2/2).
    assert!(matches!(
        open_dispute(
            conn,
            DEFAULT_WORKSPACE,
            &OpenDisputeInput {
                subject_ticket_id: t1.id.clone(),
                opened_by_session_id: "s-worker".into(),
                scope_kind: DisputeScopeKind::ApiConsistency,
                wave_key: Some("wave-a".into()),
                issue_fingerprint: Some("other-issue".into()),
                position_a: DisputePosition {
                    summary: "Another issue".into(),
                    rationale: "over cap".into(),
                    evidence_refs: vec![".knowledges/spec.md".into()],
                },
                position_b: None,
            },
            "oauth",
            Some("s-worker"),
            now + 6_020,
        ),
        Err(DisputeError::WaveCapExceeded {
            used: 2,
            cap: 2,
            ..
        })
    ));

    // D21 isolation: ws2 cannot see ws1 disputes or votes.
    assert!(get_dispute(conn, &ws2, &d2.id).unwrap().is_none());
    assert!(
        list_disputes(conn, &ws2, None, None, None, 50)
            .unwrap()
            .is_empty()
    );

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn dispute_lost_reputation_matrix_for_final_non_claim_outcomes() {
    let (dir, db, now) = setup();
    let conn = db.conn();

    set_workspace_policy(
        conn,
        DEFAULT_WORKSPACE,
        &WorkspaceCapabilityPolicy {
            dispute_voting_window_ms: 1_000,
            dispute_quorum_min_voters: 2,
            disputes_per_wave_cap: 10,
            ..WorkspaceCapabilityPolicy::default()
        },
        "user",
        Some("op"),
        now,
    )
    .unwrap();

    setup_session(conn, DEFAULT_WORKSPACE, "s-author", false, 4, now);
    setup_session(conn, DEFAULT_WORKSPACE, "s-challenger", false, 4, now);
    setup_session(conn, DEFAULT_WORKSPACE, "s-lead", true, 4, now);

    let t = create_ticket_with_manifest_and_requirements(
        conn,
        DEFAULT_WORKSPACE,
        "DisputeLost attribution matrix",
        "",
        None,
        r#"[{"op":"update","path":"src/lib.rs"}]"#,
        r#"[".knowledges/spec.md"]"#,
        &TicketRequirements::default(),
        None,
        now,
    )
    .unwrap();
    crate::tickets::try_claim_with_capability(
        conn,
        DEFAULT_WORKSPACE,
        &t.id,
        "s-author",
        Some("s-author"),
        None,
        now + 1,
        Some(60_000),
    )
    .unwrap()
    .unwrap();

    let author_key = ModelReputationKey {
        provider: "google".into(),
        family: "fam-s-author".into(),
        version: "1".into(),
        effort: ReasoningEffort::High,
    };
    let mut ts = now + 10;
    let run_case = |opener: &str,
                    scope: DisputeScopeKind,
                    fp: &str,
                    resolution: DisputeResolution,
                    now_ref: &mut i64| {
        let d = open_dispute(
            conn,
            DEFAULT_WORKSPACE,
            &OpenDisputeInput {
                subject_ticket_id: t.id.clone(),
                opened_by_session_id: opener.into(),
                scope_kind: scope,
                wave_key: Some("wave-matrix".into()),
                issue_fingerprint: Some(fp.into()),
                position_a: DisputePosition {
                    summary: format!("case {fp}"),
                    rationale: "verified".into(),
                    evidence_refs: vec![".knowledges/spec.md".into()],
                },
                position_b: None,
            },
            "oauth",
            Some(opener),
            *now_ref,
        )
        .unwrap();
        let close_ts = *now_ref + 2_000;
        resolve_dispute(
            conn,
            DEFAULT_WORKSPACE,
            &d.id,
            true,
            Some(resolution),
            "matrix resolution",
            "user",
            Some("op"),
            close_ts,
        )
        .unwrap();
        *now_ref = close_ts + 10;
    };

    // 1. External challenger + Approve (final) -> penalizes author (0 -> 1).
    run_case(
        "s-challenger",
        DisputeScopeKind::ReviewDecision,
        "ext-approve",
        DisputeResolution::Approve,
        &mut ts,
    );
    assert_eq!(
        get_reputation(conn, DEFAULT_WORKSPACE, &author_key)
            .unwrap()
            .unwrap()
            .disputes_lost,
        1
    );

    // 2. External challenger + Reject (final) -> no penalty (stays 1).
    run_case(
        "s-challenger",
        DisputeScopeKind::ReviewDecision,
        "ext-reject",
        DisputeResolution::Reject,
        &mut ts,
    );
    assert_eq!(
        get_reputation(conn, DEFAULT_WORKSPACE, &author_key)
            .unwrap()
            .unwrap()
            .disputes_lost,
        1
    );

    // 3. Author appeal + Reject (final) -> penalizes author (1 -> 2).
    run_case(
        "s-author",
        DisputeScopeKind::SpecCompliance,
        "author-reject",
        DisputeResolution::Reject,
        &mut ts,
    );
    assert_eq!(
        get_reputation(conn, DEFAULT_WORKSPACE, &author_key)
            .unwrap()
            .unwrap()
            .disputes_lost,
        2
    );

    // 4. Author appeal + Approve (final) -> no penalty (stays 2).
    run_case(
        "s-author",
        DisputeScopeKind::SpecCompliance,
        "author-approve",
        DisputeResolution::Approve,
        &mut ts,
    );
    assert_eq!(
        get_reputation(conn, DEFAULT_WORKSPACE, &author_key)
            .unwrap()
            .unwrap()
            .disputes_lost,
        2
    );

    // 5. Split (final) -> no penalty (stays 2).
    run_case(
        "s-challenger",
        DisputeScopeKind::ApiConsistency,
        "ext-split",
        DisputeResolution::Split,
        &mut ts,
    );
    assert_eq!(
        get_reputation(conn, DEFAULT_WORKSPACE, &author_key)
            .unwrap()
            .unwrap()
            .disputes_lost,
        2
    );

    // 6. DisagreeAndCommit (non-final) -> no penalty (stays 2).
    run_case(
        "s-challenger",
        DisputeScopeKind::TestResult,
        "ext-dac",
        DisputeResolution::DisagreeAndCommit,
        &mut ts,
    );
    assert_eq!(
        get_reputation(conn, DEFAULT_WORKSPACE, &author_key)
            .unwrap()
            .unwrap()
            .disputes_lost,
        2
    );

    // 7. ClaimDecision + external challenger + Approve (final) -> never penalizes (stays 2).
    run_case(
        "s-challenger",
        DisputeScopeKind::ClaimDecision,
        "claim-approve",
        DisputeResolution::Approve,
        &mut ts,
    );
    let final_rep = get_reputation(conn, DEFAULT_WORKSPACE, &author_key)
        .unwrap()
        .unwrap();
    assert_eq!(final_rep.tickets_completed, 4);
    assert_eq!(final_rep.disputes_lost, 2);
    assert!((final_rep.acceptance_rate - (4.0 / 6.0)).abs() < 1e-9);

    let audit_lost: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM audit_log
                 WHERE workspace_id = ?1 AND target_id = ?2
                   AND action = 'reputation.updated'
                   AND json_extract(metadata_json, '$.outcome') = 'dispute_lost'",
            params![DEFAULT_WORKSPACE, t.id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(audit_lost, 2);

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn spec_line_validation_transition_audit_author_exclusion_and_latest_event_id() {
    let (dir, db, now) = setup();
    let conn = db.conn();

    let ws_disk = create_workspace(
        conn,
        &NewWorkspace {
            slug: format!("ws-p2-spec-{}", std::process::id()),
            title: "P2 Spec WS".into(),
            description: String::new(),
            project_dir: dir.to_string_lossy().into_owned(),
            host: "127.0.0.1".into(),
            preferred_port: None,
            mcp_name: "ws-p2-spec".into(),
            mcp_version: "0.1.0".into(),
            mcp_instructions: String::new(),
            auth_mode: "bearer".into(),
            auto_start: false,
            symbol_source: "treesitter".into(),
            ignored_paths_json: "[]".into(),
        },
        now,
    )
    .unwrap()
    .id;

    std::fs::create_dir_all(dir.join(".knowledges")).unwrap();
    std::fs::write(dir.join(".knowledges/spec.md"), "l1\nl2\nl3\nl4\nl5\n").unwrap();
    record_knowledge_read(
        conn,
        &ws_disk,
        "s-reader",
        ".knowledges/spec.md",
        "sha-spec",
        now,
    )
    .unwrap();
    // Empty project_dir on DEFAULT_WORKSPACE must fail closed for spec:<path>:<line>.
    record_knowledge_read(
        conn,
        DEFAULT_WORKSPACE,
        "s-reader",
        ".knowledges/spec.md",
        "sha-spec",
        now,
    )
    .unwrap();

    let t = create_ticket_with_manifest_and_requirements(
        conn,
        &ws_disk,
        "Spec line check",
        "",
        None,
        "[]",
        "[]",
        &TicketRequirements::default(),
        None,
        now,
    )
    .unwrap();
    let ev_ws = verify_evidence_refs(
        conn,
        &ws_disk,
        &t.id,
        "s-reader",
        &[
            "spec:.knowledges/spec.md:5".into(),
            "spec:.knowledges/spec.md:6".into(),
            "spec:.knowledges/missing.md:1".into(),
            "knowledge:.knowledges/spec.md".into(),
        ],
    )
    .unwrap();
    assert_eq!(
        ev_ws.verified_refs,
        vec![
            "spec:.knowledges/spec.md:5",
            "knowledge:.knowledges/spec.md"
        ]
    );
    assert_eq!(
        ev_ws.unverified_refs,
        vec![
            "spec:.knowledges/spec.md:6",
            "spec:.knowledges/missing.md:1"
        ]
    );

    let ev_empty_proj = verify_evidence_refs(
        conn,
        DEFAULT_WORKSPACE,
        "t-any",
        "s-reader",
        &["spec:.knowledges/spec.md:1".into()],
    )
    .unwrap();
    assert!(ev_empty_proj.verified_refs.is_empty());

    // Transition audit records mcp_session_id so author exclusion survives later reassignment.
    setup_session(conn, &ws_disk, "s-prev-owner", false, 3, now);
    crate::tickets::try_claim_with_capability(
        conn,
        &ws_disk,
        &t.id,
        "s-prev-owner",
        Some("s-prev-owner"),
        None,
        now + 1,
        Some(60_000),
    )
    .unwrap()
    .unwrap();
    transition(
        conn,
        &ws_disk,
        &t.id,
        TicketState::InProgress,
        Actor::Agent,
        Some("s-prev-owner"),
        "working",
        now + 2,
    )
    .unwrap();
    // Remove ticket.claim audit row & clear ticket session so ONLY ticket.transition proves authorship.
    conn.execute(
        "DELETE FROM audit_log WHERE workspace_id = ?1 AND target_id = ?2 AND action = 'ticket.claim'",
        params![ws_disk, t.id],
    )
    .unwrap();
    conn.execute(
        "UPDATE tickets SET mcp_session_id = NULL, created_by_session_id = NULL WHERE workspace_id = ?1 AND id = ?2",
        params![ws_disk, t.id],
    )
    .unwrap();
    assert!(is_session_ticket_author(conn, &ws_disk, &t.id, "s-prev-owner").unwrap());
    assert!(!is_session_ticket_author(conn, &ws_disk, &t.id, "s-reader").unwrap());

    // latest_governance_event_id matches durable audit_log row & isolates workspaces (D21).
    let disp = open_dispute(
        conn,
        &ws_disk,
        &OpenDisputeInput {
            subject_ticket_id: t.id.clone(),
            opened_by_session_id: "s-reader".into(),
            scope_kind: DisputeScopeKind::SpecCompliance,
            wave_key: Some("wave-p2".into()),
            issue_fingerprint: Some("line-check".into()),
            position_a: DisputePosition {
                summary: "Line 5 conflict".into(),
                rationale: "confirmed".into(),
                evidence_refs: vec!["spec:.knowledges/spec.md:5".into()],
            },
            position_b: None,
        },
        "oauth",
        Some("s-reader"),
        now + 10,
    )
    .unwrap();
    let opened_id = latest_governance_event_id(conn, &ws_disk, "dispute.opened", Some(&disp.id))
        .unwrap()
        .unwrap();
    assert!(!opened_id.is_empty());
    assert!(
        latest_governance_event_id(conn, DEFAULT_WORKSPACE, "dispute.opened", Some(&disp.id))
            .unwrap()
            .is_none()
    );
    assert!(
        latest_governance_event_id(conn, &ws_disk, "workspace.log", None)
            .unwrap()
            .is_none()
    );

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn t_sh_6_ticket_emergency_escalated_cursor_and_catchup() {
    let (dir, db, now) = setup();
    let conn = db.conn();
    let ws_other = create_workspace(
        conn,
        &NewWorkspace {
            slug: "ws-emg-other".into(),
            title: "Other Emergency WS".into(),
            description: String::new(),
            project_dir: dir.to_string_lossy().into_owned(),
            host: "127.0.0.1".into(),
            preferred_port: None,
            mcp_name: "emg-other".into(),
            mcp_version: "0.1.0".into(),
            mcp_instructions: String::new(),
            auth_mode: "bearer".into(),
            auto_start: false,
            symbol_source: "auto".into(),
            ignored_paths_json: "[]".into(),
        },
        now,
    )
    .unwrap()
    .id;

    let mk_due_emergency = |ws: &str, title: &str, due_at: i64| -> String {
        let t = crate::tickets::create_ticket(conn, ws, title, "", "[]", None, now).unwrap();
        conn.execute(
            "UPDATE tickets
                    SET state = 'requested',
                        request_urgency = 'emergency',
                        created_by_session_id = 's-creator',
                        emergency_at = ?1
                  WHERE workspace_id = ?2 AND id = ?3",
            params![due_at, ws, t.id],
        )
        .unwrap();
        t.id
    };

    let t1 = mk_due_emergency(DEFAULT_WORKSPACE, "Emergency 1", now + 10);
    let t2 = mk_due_emergency(DEFAULT_WORKSPACE, "Emergency 2", now + 10);
    let t_other = mk_due_emergency(&ws_other, "Other Emergency", now + 10);

    // Escalate t1 and t2 at the exact same millisecond to exercise `(created_at, id)` tie-breaking.
    let escalated = crate::tickets::escalate_due_emergency_requests(conn, now + 20).unwrap();
    assert_eq!(escalated.len(), 3);

    let id1 = latest_governance_event_id(conn, DEFAULT_WORKSPACE, "ticket.emergency", Some(&t1))
        .unwrap()
        .expect("expected audit cursor for t1");
    let id2 = latest_governance_event_id(conn, DEFAULT_WORKSPACE, "ticket.emergency", Some(&t2))
        .unwrap()
        .expect("expected audit cursor for t2");
    assert_ne!(id1, id2);
    assert!(
        latest_governance_event_id(conn, &ws_other, "ticket.emergency", Some(&t1))
            .unwrap()
            .is_none()
    );
    assert!(
        latest_governance_event_id(conn, &ws_other, "ticket.emergency", Some(&t_other))
            .unwrap()
            .is_some()
    );

    let all_default =
        list_governance_events(conn, Some(DEFAULT_WORKSPACE), Some(0), None, 20).unwrap();
    assert_eq!(all_default.len(), 2);
    assert!(all_default.iter().all(|e| e.event == "ticket.emergency"));
    assert!(
        all_default
            .iter()
            .all(|e| e.action == "ticket.emergency_escalated")
    );

    let first = &all_default[0];
    let second = &all_default[1];
    let after_first =
        list_governance_events(conn, Some(DEFAULT_WORKSPACE), None, Some(&first.id), 20).unwrap();
    assert_eq!(after_first.len(), 1);
    assert_eq!(after_first[0].id, second.id);
    assert_eq!(after_first[0].event, "ticket.emergency");

    let other_only = list_governance_events(conn, Some(&ws_other), Some(0), None, 20).unwrap();
    assert_eq!(other_only.len(), 1);
    assert_eq!(other_only[0].target_id, t_other);

    std::fs::remove_dir_all(&dir).ok();
}
