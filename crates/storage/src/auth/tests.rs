use rusqlite::Connection;

use super::*;

const PEPPER: &[u8] = b"test-pepper";

fn conn() -> (std::path::PathBuf, Connection) {
    let dir = std::env::temp_dir().join(format!(
        "mcp-studio-auth-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let db_path = dir.join("t.db");
    let db = crate::db::Db::open(&db_path).unwrap();
    crate::db::migrate(&db, &db_path, &dir.join("b"), 1).unwrap();
    crate::db::seed_dev_workspace(db.conn()).unwrap();
    (dir, rusqlite::Connection::open(&db_path).unwrap())
}

fn dev_ws() -> &'static str {
    crate::tickets::DEFAULT_WORKSPACE
}

#[test]
fn token_create_use_revoke() {
    let (dir, c) = conn();
    let scopes = vec!["tools:read".to_string(), "tickets:write".to_string()];
    let created = create_token(&c, dev_ws(), &scopes, None, 100, PEPPER).unwrap();
    assert!(created.plaintext.starts_with("mcs_"));
    assert!(created.token.prefix.starts_with("mcs_"));

    let p = verify_token(&c, &created.plaintext, 200, PEPPER).unwrap();
    assert_eq!(p.token_id, created.token.id);
    assert_eq!(p.scopes, scopes);

    // fake token is rejected
    assert!(matches!(
        verify_token(&c, "mcs_fake_not-found", 200, PEPPER),
        Err(AuthError::TokenNotFound)
    ));

    assert!(revoke_token(&c, &created.token.id, 300).unwrap());
    assert!(matches!(
        verify_token(&c, &created.plaintext, 400, PEPPER),
        Err(AuthError::TokenRevoked)
    ));
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn expired_token_rejected() {
    let (dir, c) = conn();
    let created = create_token(
        &c,
        dev_ws(),
        &["tools:read".to_string()],
        Some(500),
        100,
        PEPPER,
    )
    .unwrap();
    assert!(matches!(
        verify_token(&c, &created.plaintext, 600, PEPPER),
        Err(AuthError::TokenExpired)
    ));
    assert!(verify_token(&c, &created.plaintext, 400, PEPPER).is_ok());
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn unknown_scope_rejected() {
    let (dir, c) = conn();
    let err = create_token(&c, dev_ws(), &["admin".to_string()], None, 1, PEPPER).unwrap_err();
    assert!(matches!(err, AuthError::InvalidScope(_)));
    let legacy =
        create_token(&c, dev_ws(), &["tools:write".to_string()], None, 1, PEPPER).unwrap_err();
    assert!(matches!(legacy, AuthError::InvalidScope(_)));
    let bad_cmd =
        create_token(&c, dev_ws(), &["cmd:../sh".to_string()], None, 1, PEPPER).unwrap_err();
    assert!(matches!(bad_cmd, AuthError::InvalidScope(_)));
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn scope_d28_inheritance_and_dynamic_cmd() {
    let scopes = vec![
        "virtual:write".to_string(),
        "tools:job".to_string(),
        "cmd:cargo".to_string(),
        "knowledges:read".to_string(),
    ];
    let norm = normalize_scopes(&scopes).unwrap();
    assert_eq!(norm.len(), 4);
    assert!(has_scope(&norm, "virtual:write"));
    assert!(has_scope(&norm, "tools:read"));
    assert!(has_scope(&norm, "tools:job"));
    assert!(has_scope(&norm, "cmd:cargo"));
    assert!(!has_scope(&norm, "proxy:write"));
}

#[test]
fn rotation_revokes_old_creates_new() {
    let (dir, c) = conn();
    let created =
        create_token(&c, dev_ws(), &["tools:read".to_string()], None, 100, PEPPER).unwrap();
    let rotated = rotate_token(&c, &created.token.id, 200, PEPPER).unwrap();
    assert_ne!(rotated.plaintext, created.plaintext);
    assert!(verify_token(&c, &created.plaintext, 200, PEPPER).is_err());
    assert!(verify_token(&c, &rotated.plaintext, 200, PEPPER).is_ok());
    // scopes are preserved
    assert_eq!(rotated.token.scopes, vec!["tools:read".to_string()]);
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn list_and_purge() {
    let (dir, c) = conn();
    create_token(&c, dev_ws(), &[], Some(10), 1, PEPPER).unwrap();
    create_token(&c, dev_ws(), &[], None, 2, PEPPER).unwrap();
    assert_eq!(list_tokens(&c, dev_ws()).unwrap().len(), 2);
    assert_eq!(purge_expired_tokens(&c, 100).unwrap(), 1);
    assert_eq!(list_tokens(&c, dev_ws()).unwrap().len(), 1);
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn oauth_config_upsert_get_delete() {
    let (dir, c) = conn();
    let cfg = OAuthConfig {
        workspace_id: dev_ws().to_string(),
        issuer: "https://idp.example".to_string(),
        client_id: Some("client-1".to_string()),
        scopes: vec!["tools:read".to_string()],
        audience: Some("mcp-studio".to_string()),
        resource: Some("http://127.0.0.1:9845".to_string()),
        pkce_required: true,
        jwks_cache_ttl_ms: 600_000,
        introspection: false,
        access_token_ttl_secs: None,
        updated_at: 0,
    };
    upsert_oauth_config(&c, &cfg, 5).unwrap();
    let got = get_oauth_config(&c, dev_ws()).unwrap().unwrap();
    assert_eq!(got.issuer, "https://idp.example");
    assert!(got.pkce_required);
    assert_eq!(got.scopes, vec!["tools:read".to_string()]);

    // upsert overwrites
    let mut cfg2 = cfg.clone();
    cfg2.issuer = "https://idp2.example".to_string();
    upsert_oauth_config(&c, &cfg2, 6).unwrap();
    assert_eq!(
        get_oauth_config(&c, dev_ws()).unwrap().unwrap().issuer,
        "https://idp2.example"
    );

    assert!(delete_oauth_config(&c, dev_ws()).unwrap());
    assert!(get_oauth_config(&c, dev_ws()).unwrap().is_none());
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn workspace_auth_mode_read() {
    let (dir, c) = conn();
    assert_eq!(
        workspace_auth_mode(&c, dev_ws()).unwrap().as_deref(),
        Some("none")
    );
    assert!(workspace_auth_mode(&c, "does-not-exist").unwrap().is_none());
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn aud21_refresh_token_peek_atomic_rotate_grace_window_and_revoke_by_id() {
    let (dir, c) = conn();
    c.execute(
        "INSERT INTO users (id, username, display_name, password_hash, created_at, updated_at) VALUES (1, 'admin', 'Admin', 'hash', 1, 1)",
        [],
    )
    .unwrap();
    let scopes = vec!["tools:read".to_string()];
    let t0 = 1_000_000i64;
    store_refresh_token(
        &c,
        &NewRefreshToken {
            raw_token: "rt-1",
            workspace_id: dev_ws(),
            client_id: "cli-1",
            user_id: 1,
            scopes: &scopes,
            resource: Some("https://mcp.example/mcp"),
            single_session: false,
            expires_at: t0 + DEFAULT_OAUTH_REFRESH_TTL_MS,
            now: t0,
            pepper: PEPPER,
        },
    )
    .unwrap();

    // Peek is read-only and keeps rt-1 active
    assert!(matches!(
        peek_refresh_token(&c, dev_ws(), "rt-1", t0 + 100, PEPPER).unwrap(),
        RefreshTokenLookup::Active(_)
    ));
    assert!(matches!(
        peek_refresh_token(&c, dev_ws(), "rt-1", t0 + 200, PEPPER).unwrap(),
        RefreshTokenLookup::Active(_)
    ));

    // Atomic rotate rt-1 -> rt-2
    let rot = rotate_refresh_token_atomic(
        &c,
        dev_ws(),
        "rt-1",
        &NewRefreshToken {
            raw_token: "rt-2",
            workspace_id: dev_ws(),
            client_id: "cli-1",
            user_id: 1,
            scopes: &scopes,
            resource: Some("https://mcp.example/mcp"),
            single_session: false,
            expires_at: t0 + 500 + DEFAULT_OAUTH_REFRESH_TTL_MS,
            now: t0 + 500,
            pepper: PEPPER,
        },
    )
    .unwrap();
    assert!(matches!(rot, RefreshTokenLookup::Active(_)));

    // Concurrent request with rt-1 within grace window returns GraceConflict WITHOUT revoking rt-2
    let grace = rotate_refresh_token_atomic(
        &c,
        dev_ws(),
        "rt-1",
        &NewRefreshToken {
            raw_token: "rt-3",
            workspace_id: dev_ws(),
            client_id: "cli-1",
            user_id: 1,
            scopes: &scopes,
            resource: Some("https://mcp.example/mcp"),
            single_session: false,
            expires_at: t0 + 5_000 + DEFAULT_OAUTH_REFRESH_TTL_MS,
            now: t0 + 5_000,
            pepper: PEPPER,
        },
    )
    .unwrap();
    assert!(matches!(grace, RefreshTokenLookup::GraceConflict));
    assert!(matches!(
        peek_refresh_token(&c, dev_ws(), "rt-2", t0 + 6_000, PEPPER).unwrap(),
        RefreshTokenLookup::Active(_)
    ));

    // List & revoke by id
    let active = list_refresh_tokens(&c, dev_ws()).unwrap();
    assert_eq!(active.len(), 1);
    assert_eq!(active[0].client_id, "cli-1");
    assert!(revoke_refresh_token_by_id(&c, dev_ws(), &active[0].token_id, t0 + 7_000).unwrap());
    assert!(list_refresh_tokens(&c, dev_ws()).unwrap().is_empty());

    // Replay of rt-1 outside grace window revokes any newly issued active token in same family
    store_refresh_token(
        &c,
        &NewRefreshToken {
            raw_token: "rt-4",
            workspace_id: dev_ws(),
            client_id: "cli-1",
            user_id: 1,
            scopes: &scopes,
            resource: Some("https://mcp.example/mcp"),
            single_session: false,
            expires_at: t0 + 100_000 + DEFAULT_OAUTH_REFRESH_TTL_MS,
            now: t0 + 10_000,
            pepper: PEPPER,
        },
    )
    .unwrap();
    let replay = rotate_refresh_token_atomic(
        &c,
        dev_ws(),
        "rt-1",
        &NewRefreshToken {
            raw_token: "rt-5",
            workspace_id: dev_ws(),
            client_id: "cli-1",
            user_id: 1,
            scopes: &scopes,
            resource: Some("https://mcp.example/mcp"),
            single_session: false,
            expires_at: t0 + 200_000 + DEFAULT_OAUTH_REFRESH_TTL_MS,
            now: t0 + 500 + REFRESH_GRACE_WINDOW_MS + 1_000,
            pepper: PEPPER,
        },
    )
    .unwrap();
    assert!(matches!(replay, RefreshTokenLookup::ReplayRevoked));
    assert!(list_refresh_tokens(&c, dev_ws()).unwrap().is_empty());

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn f26_auth_code_peek_grace_replay_and_dcr_pruning() {
    let (dir, c) = conn();
    c.execute(
        "INSERT INTO users (id, username, display_name, password_hash, created_at, updated_at) VALUES (1, 'admin', 'Admin', 'hash', 1, 1)",
        [],
    )
    .unwrap();
    let scopes = vec!["tools:read".to_string()];
    let t0 = 5_000_000i64;
    let challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    // 1. peek_auth_code is read-only and leaves the code active
    store_auth_code(
        &c,
        &NewAuthCode {
            raw_code: "code-1",
            workspace_id: dev_ws(),
            client_id: "cli-a",
            user_id: 1,
            redirect_uri: "https://client.example/cb",
            code_challenge: challenge,
            code_challenge_method: "S256",
            scopes: &scopes,
            resource: Some("https://mcp.example/mcp"),
            single_session: false,
            expires_at: t0 + 600_000,
            now: t0,
            pepper: PEPPER,
        },
    )
    .unwrap();
    assert!(matches!(
        peek_auth_code(&c, dev_ws(), "code-1", t0 + 100, PEPPER).unwrap(),
        AuthCodeLookup::Active(_)
    ));
    assert!(
        consume_auth_code(&c, dev_ws(), "code-1", t0 + 200, PEPPER)
            .unwrap()
            .is_some()
    );

    // Store an active refresh token for cli-a
    store_refresh_token(
        &c,
        &NewRefreshToken {
            raw_token: "rt-cli-a",
            workspace_id: dev_ws(),
            client_id: "cli-a",
            user_id: 1,
            scopes: &scopes,
            resource: Some("https://mcp.example/mcp"),
            single_session: false,
            expires_at: t0 + DEFAULT_OAUTH_REFRESH_TTL_MS,
            now: t0 + 200,
            pepper: PEPPER,
        },
    )
    .unwrap();

    // 2. Replay within REFRESH_GRACE_WINDOW_MS returns GraceConflict and keeps rt-cli-a alive
    assert!(matches!(
        peek_auth_code(&c, dev_ws(), "code-1", t0 + 1_000, PEPPER).unwrap(),
        AuthCodeLookup::GraceConflict
    ));
    assert!(
        consume_auth_code(&c, dev_ws(), "code-1", t0 + 1_000, PEPPER)
            .unwrap()
            .is_none()
    );
    assert_eq!(list_refresh_tokens(&c, dev_ws()).unwrap().len(), 1);

    // 3. Replay outside REFRESH_GRACE_WINDOW_MS returns ReplayRevoked and revokes rt-cli-a
    let after_grace = t0 + 200 + REFRESH_GRACE_WINDOW_MS + 1;
    assert!(matches!(
        peek_auth_code(&c, dev_ws(), "code-1", after_grace, PEPPER).unwrap(),
        AuthCodeLookup::ReplayRevoked
    ));
    assert!(
        consume_auth_code(&c, dev_ws(), "code-1", after_grace, PEPPER)
            .unwrap()
            .is_none()
    );
    assert!(list_refresh_tokens(&c, dev_ws()).unwrap().is_empty());

    // 4. DCR pruning deletes oldest idle tokenless clients, preserves recent or token-holding ones
    let idle_ms = 7 * 24 * 60 * 60 * 1000i64;
    let old_ts = t0 - idle_ms - 1_000;
    let d1 = create_dynamic_client(
        &c,
        &NewDynamicOAuthClient {
            workspace_id: dev_ws(),
            client_name: "Old Idle No-Token",
            redirect_uris: &["https://c1.example/cb".into()],
            grant_types: &["authorization_code".into()],
            response_types: &["code".into()],
            token_endpoint_auth_method: "none",
            client_secret_hash: None,
            scopes: &scopes,
            now: old_ts,
        },
    )
    .unwrap();
    let d2 = create_dynamic_client(
        &c,
        &NewDynamicOAuthClient {
            workspace_id: dev_ws(),
            client_name: "Old With Active RT",
            redirect_uris: &["https://c2.example/cb".into()],
            grant_types: &["authorization_code".into()],
            response_types: &["code".into()],
            token_endpoint_auth_method: "none",
            client_secret_hash: None,
            scopes: &scopes,
            now: old_ts,
        },
    )
    .unwrap();
    store_refresh_token(
        &c,
        &NewRefreshToken {
            raw_token: "rt-d2",
            workspace_id: dev_ws(),
            client_id: &d2.client_id,
            user_id: 1,
            scopes: &scopes,
            resource: None,
            single_session: false,
            expires_at: t0 + DEFAULT_OAUTH_REFRESH_TTL_MS,
            now: t0,
            pepper: PEPPER,
        },
    )
    .unwrap();
    let d3 = create_dynamic_client(
        &c,
        &NewDynamicOAuthClient {
            workspace_id: dev_ws(),
            client_name: "Recent No-Token",
            redirect_uris: &["https://c3.example/cb".into()],
            grant_types: &["authorization_code".into()],
            response_types: &["code".into()],
            token_endpoint_auth_method: "none",
            client_secret_hash: None,
            scopes: &scopes,
            now: t0 - 1_000,
        },
    )
    .unwrap();

    let pruned = prune_dynamic_clients(&c, dev_ws(), t0, idle_ms, 16).unwrap();
    assert_eq!(pruned, 1);
    assert!(
        get_dynamic_client(&c, dev_ws(), &d1.client_id)
            .unwrap()
            .is_none()
    );
    assert!(
        get_dynamic_client(&c, dev_ws(), &d2.client_id)
            .unwrap()
            .is_some()
    );
    assert!(
        get_dynamic_client(&c, dev_ws(), &d3.client_id)
            .unwrap()
            .is_some()
    );

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn f28_single_session_and_remembered_consent_roundtrip() {
    let (dir, c) = conn();
    c.execute(
        "INSERT INTO users (id, username, display_name, password_hash, created_at, updated_at) VALUES (1, 'admin', 'Admin', 'hash', 1, 1)",
        [],
    )
    .unwrap();
    let scopes = vec!["tools:read".to_string(), "tickets:read".to_string()];
    let t0 = 9_000_000i64;
    let challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    store_auth_code(
        &c,
        &NewAuthCode {
            raw_code: "code-ss",
            workspace_id: dev_ws(),
            client_id: "cli-ss",
            user_id: 1,
            redirect_uri: "https://client.example/cb",
            code_challenge: challenge,
            code_challenge_method: "S256",
            scopes: &scopes,
            resource: Some("https://mcp.example/mcp"),
            single_session: true,
            expires_at: t0 + 600_000,
            now: t0,
            pepper: PEPPER,
        },
    )
    .unwrap();
    let peeked = match peek_auth_code(&c, dev_ws(), "code-ss", t0 + 10, PEPPER).unwrap() {
        AuthCodeLookup::Active(r) => r,
        other => panic!("expected active code, got {other:?}"),
    };
    assert!(peeked.single_session);
    let consumed = consume_auth_code(&c, dev_ws(), "code-ss", t0 + 20, PEPPER)
        .unwrap()
        .unwrap();
    assert!(consumed.single_session);

    store_refresh_token(
        &c,
        &NewRefreshToken {
            raw_token: "rt-ss-1",
            workspace_id: dev_ws(),
            client_id: "cli-ss",
            user_id: 1,
            scopes: &scopes,
            resource: Some("https://mcp.example/mcp"),
            single_session: true,
            expires_at: t0 + DEFAULT_OAUTH_REFRESH_TTL_MS,
            now: t0 + 20,
            pepper: PEPPER,
        },
    )
    .unwrap();
    let peek_rt = match peek_refresh_token(&c, dev_ws(), "rt-ss-1", t0 + 30, PEPPER).unwrap() {
        RefreshTokenLookup::Active(r) => r,
        other => panic!("expected active rt, got {other:?}"),
    };
    assert!(peek_rt.single_session);
    let listed = list_refresh_tokens(&c, dev_ws()).unwrap();
    assert_eq!(listed.len(), 1);
    assert!(listed[0].single_session);

    let rot = rotate_refresh_token_atomic(
        &c,
        dev_ws(),
        "rt-ss-1",
        &NewRefreshToken {
            raw_token: "rt-ss-2",
            workspace_id: dev_ws(),
            client_id: "cli-ss",
            user_id: 1,
            scopes: &scopes,
            resource: Some("https://mcp.example/mcp"),
            single_session: true,
            expires_at: t0 + 500 + DEFAULT_OAUTH_REFRESH_TTL_MS,
            now: t0 + 500,
            pepper: PEPPER,
        },
    )
    .unwrap();
    match rot {
        RefreshTokenLookup::Active(r) => assert!(r.single_session),
        other => panic!("expected active rotate, got {other:?}"),
    }
    let peek_rt2 = match peek_refresh_token(&c, dev_ws(), "rt-ss-2", t0 + 600, PEPPER).unwrap() {
        RefreshTokenLookup::Active(r) => r,
        other => panic!("expected active rt2, got {other:?}"),
    };
    assert!(peek_rt2.single_session);

    // Remembered consent upsert / find / revoke
    let saved = upsert_remembered_consent(
        &c,
        &UpsertRememberedConsent {
            target_kind: "workspace",
            target_id: dev_ws(),
            user_id: 1,
            client_id: "cli-ss",
            redirect_uri: "https://client.example/cb",
            resource: "https://mcp.example/mcp",
            scopes: &scopes,
            single_session: true,
            now: t0 + 1_000,
        },
    )
    .unwrap();
    assert!(saved.single_session);
    assert_eq!(saved.scopes, scopes);
    assert!(saved.revoked_at.is_none());

    let found = find_remembered_consent(
        &c,
        "workspace",
        dev_ws(),
        "cli-ss",
        "https://client.example/cb",
        "https://mcp.example/mcp",
    )
    .unwrap()
    .unwrap();
    assert_eq!(found, saved);

    // Upsert updates single_session & updated_at cleanly
    let updated = upsert_remembered_consent(
        &c,
        &UpsertRememberedConsent {
            target_kind: "workspace",
            target_id: dev_ws(),
            user_id: 1,
            client_id: "cli-ss",
            redirect_uri: "https://client.example/cb",
            resource: "https://mcp.example/mcp",
            scopes: &["tools:read".to_string()],
            single_session: false,
            now: t0 + 2_000,
        },
    )
    .unwrap();
    assert!(!updated.single_session);
    assert_eq!(updated.scopes, vec!["tools:read".to_string()]);
    assert_eq!(updated.created_at, t0 + 1_000);
    assert_eq!(updated.updated_at, t0 + 2_000);

    let revoked =
        revoke_remembered_consent(&c, "workspace", dev_ws(), "cli-ss", t0 + 3_000).unwrap();
    assert_eq!(revoked, 1);
    assert!(
        find_remembered_consent(
            &c,
            "workspace",
            dev_ws(),
            "cli-ss",
            "https://client.example/cb",
            "https://mcp.example/mcp",
        )
        .unwrap()
        .is_none()
    );

    std::fs::remove_dir_all(&dir).ok();
}
