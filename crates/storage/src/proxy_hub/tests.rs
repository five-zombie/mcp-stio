use super::*;
use crate::db::{Db, migrate};

fn test_db() -> Db {
    let dir = std::env::temp_dir().join(format!(
        "mcp_studio_proxy_hub_test_{}_{}",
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
fn f25_proxy_hub_crud_ssrf_auth_tokens_and_aead_secrets() {
    let db = test_db();
    let key = [7u8; 32];
    let pepper = [9u8; 32];
    let local_target = format!("http://{}:{}/mcp", std::net::Ipv4Addr::LOCALHOST, 9121);
    let meta_target = format!("http://{}/latest/meta-data", "169.254.169.254");

    // 1. Progressive creation by name with localhost target allowed by default
    let px = create_proxy(
        db.conn(),
        &NewProxyInstance {
            slug: None,
            title: "Serena Local".into(),
            description: "Local Serena MCP".into(),
            host: "127.0.0.1".into(),
            preferred_port: Some(9210),
            target_url: local_target,
            transport: "streamable".into(),
            timeout_ms: DEFAULT_TIMEOUT_MS,
            allow_localhost_target: true,
            auto_start: false,
        },
        2_000,
    )
    .unwrap();
    assert_eq!(px.slug, "serena-local");
    assert!(px.allow_localhost_target);

    // 2. Cloud metadata SSRF is ALWAYS blocked even when allow_localhost_target=true
    let ssrf_err = update_proxy(
        db.conn(),
        &px.id,
        &ProxyInstancePatch {
            target_url: Some(meta_target),
            ..Default::default()
        },
        2_100,
    )
    .unwrap_err();
    assert!(ssrf_err.to_string().contains("blocked"));

    // 3. Default auth is passthrough; public tunnel requires confirm_target_handles_auth or edge auth
    let methods = list_auth_methods(db.conn(), &px.id).unwrap();
    assert_eq!(methods.len(), 1);
    assert_eq!(methods[0].method, "passthrough");
    assert!(!proxy_allows_public_tunnel(db.conn(), &px).unwrap());

    let px_confirmed = update_proxy(
        db.conn(),
        &px.id,
        &ProxyInstancePatch {
            confirm_target_handles_auth: Some(true),
            ..Default::default()
        },
        2_200,
    )
    .unwrap();
    assert!(proxy_allows_public_tunnel(db.conn(), &px_confirmed).unwrap());

    // 4. Multi-Auth (bearer + oauth) & token lifecycle
    set_auth_methods(
        db.conn(),
        &px.id,
        &[
            ProxyAuthMethod {
                method: "bearer".into(),
                applies_to: "all".into(),
                enabled: true,
                updated_at: 2_300,
            },
            ProxyAuthMethod {
                method: "oauth".into(),
                applies_to: "public_only".into(),
                enabled: true,
                updated_at: 2_300,
            },
        ],
        2_300,
    )
    .unwrap();
    let created = create_token(db.conn(), &px.id, None, 2_400, &pepper).unwrap();
    assert!(created.plaintext.starts_with("mcs_"));
    let verified = verify_token(db.conn(), &px.id, &created.plaintext, 2_500, &pepper).unwrap();
    assert_eq!(verified.id, created.token.id);
    assert!(revoke_token(db.conn(), &px.id, &created.token.id, 2_600).unwrap());
    assert!(matches!(
        verify_token(db.conn(), &px.id, &created.plaintext, 2_700, &pepper),
        Err(ProxyHubError::TokenRevoked)
    ));

    // 5. AEAD secret forwarded headers & cleanup on delete
    put_secret_header(
        db.conn(),
        &key,
        1,
        &px.id,
        "X-Serena-Key",
        "super-secret-val",
        2_800,
    )
    .unwrap();
    assert_eq!(
        list_secret_header_names(db.conn(), &px.id).unwrap(),
        vec!["X-Serena-Key".to_string()]
    );
    let dec = load_decrypted_secret_headers(db.conn(), &key, &px.id).unwrap();
    assert_eq!(
        dec,
        vec![("X-Serena-Key".to_string(), "super-secret-val".to_string())]
    );

    assert!(delete_proxy(db.conn(), &px.id).unwrap());
    assert!(get_proxy(db.conn(), &px.id).unwrap().is_none());
    assert!(
        list_secret_header_names(db.conn(), &px.id)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn aud21_proxy_refresh_token_atomic_rotate_grace_window_and_revoke_by_id() {
    let db = test_db();
    db.conn()
            .execute(
                "INSERT INTO users (id, username, display_name, password_hash, created_at, updated_at) VALUES (1, 'admin', 'Admin', 'hash', 1, 1)",
                [],
            )
            .unwrap();
    let px = create_proxy(
        db.conn(),
        &NewProxyInstance {
            slug: Some("px-rt-test".into()),
            title: "PX RT".into(),
            description: String::new(),
            host: "127.0.0.1".into(),
            preferred_port: Some(19911),
            target_url: "https://upstream.example/mcp".into(),
            transport: "streamable".into(),
            timeout_ms: DEFAULT_TIMEOUT_MS,
            allow_localhost_target: false,
            auto_start: false,
        },
        1000,
    )
    .unwrap();
    let pepper = b"px-pepper";
    let t0 = 2_000_000i64;
    store_refresh_token(
        db.conn(),
        &NewRefreshToken {
            raw_token: "prt-1",
            workspace_id: &px.id,
            client_id: "pcli-1",
            user_id: 1,
            scopes: &[],
            resource: Some("https://px.example"),
            single_session: false,
            expires_at: t0 + crate::auth::DEFAULT_OAUTH_REFRESH_TTL_MS,
            now: t0,
            pepper,
        },
    )
    .unwrap();

    assert!(matches!(
        peek_refresh_token(db.conn(), &px.id, "prt-1", t0 + 100, pepper).unwrap(),
        RefreshTokenLookup::Active(_)
    ));

    let rot = rotate_refresh_token_atomic(
        db.conn(),
        &px.id,
        "prt-1",
        &NewRefreshToken {
            raw_token: "prt-2",
            workspace_id: &px.id,
            client_id: "pcli-1",
            user_id: 1,
            scopes: &[],
            resource: Some("https://px.example"),
            single_session: false,
            expires_at: t0 + 500 + crate::auth::DEFAULT_OAUTH_REFRESH_TTL_MS,
            now: t0 + 500,
            pepper,
        },
    )
    .unwrap();
    assert!(matches!(rot, RefreshTokenLookup::Active(_)));

    // Concurrent request within grace window does NOT revoke prt-2
    let grace = rotate_refresh_token_atomic(
        db.conn(),
        &px.id,
        "prt-1",
        &NewRefreshToken {
            raw_token: "prt-3",
            workspace_id: &px.id,
            client_id: "pcli-1",
            user_id: 1,
            scopes: &[],
            resource: Some("https://px.example"),
            single_session: false,
            expires_at: t0 + 5_000 + crate::auth::DEFAULT_OAUTH_REFRESH_TTL_MS,
            now: t0 + 5_000,
            pepper,
        },
    )
    .unwrap();
    assert!(matches!(grace, RefreshTokenLookup::GraceConflict));

    let active = list_refresh_tokens(db.conn(), &px.id).unwrap();
    assert_eq!(active.len(), 1);
    assert!(
        revoke_refresh_token_by_id(db.conn(), &px.id, &active[0].token_id, t0 + 6_000).unwrap()
    );
    assert!(list_refresh_tokens(db.conn(), &px.id).unwrap().is_empty());
}

#[test]
fn f26_proxy_auth_code_peek_grace_replay_and_dcr_pruning() {
    let db = test_db();
    db.conn()
            .execute(
                "INSERT INTO users (id, username, display_name, password_hash, created_at, updated_at) VALUES (1, 'admin', 'Admin', 'hash', 1, 1)",
                [],
            )
            .unwrap();
    let px = create_proxy(
        db.conn(),
        &NewProxyInstance {
            slug: Some("px-f26-test".into()),
            title: "PX F26".into(),
            description: String::new(),
            host: "127.0.0.1".into(),
            preferred_port: Some(19912),
            target_url: "https://upstream.example/mcp".into(),
            transport: "streamable".into(),
            timeout_ms: DEFAULT_TIMEOUT_MS,
            allow_localhost_target: false,
            auto_start: false,
        },
        1000,
    )
    .unwrap();
    let pepper = b"px-pepper";
    let t0 = 5_000_000i64;
    let challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    store_auth_code(
        db.conn(),
        &NewAuthCode {
            raw_code: "px-code-1",
            workspace_id: &px.id,
            client_id: "pcli-a",
            user_id: 1,
            redirect_uri: "https://client.example/cb",
            code_challenge: challenge,
            code_challenge_method: "S256",
            scopes: &[],
            resource: Some("https://px.example"),
            single_session: false,
            expires_at: t0 + 600_000,
            now: t0,
            pepper,
        },
    )
    .unwrap();
    assert!(matches!(
        peek_auth_code(db.conn(), &px.id, "px-code-1", t0 + 100, pepper).unwrap(),
        AuthCodeLookup::Active(_)
    ));
    assert!(
        consume_auth_code(db.conn(), &px.id, "px-code-1", t0 + 200, pepper)
            .unwrap()
            .is_some()
    );
    store_refresh_token(
        db.conn(),
        &NewRefreshToken {
            raw_token: "prt-cli-a",
            workspace_id: &px.id,
            client_id: "pcli-a",
            user_id: 1,
            scopes: &[],
            resource: Some("https://px.example"),
            single_session: false,
            expires_at: t0 + crate::auth::DEFAULT_OAUTH_REFRESH_TTL_MS,
            now: t0 + 200,
            pepper,
        },
    )
    .unwrap();

    // Grace window replay preserves active refresh token
    assert!(matches!(
        peek_auth_code(db.conn(), &px.id, "px-code-1", t0 + 1_000, pepper).unwrap(),
        AuthCodeLookup::GraceConflict
    ));
    assert!(
        consume_auth_code(db.conn(), &px.id, "px-code-1", t0 + 1_000, pepper)
            .unwrap()
            .is_none()
    );
    assert_eq!(list_refresh_tokens(db.conn(), &px.id).unwrap().len(), 1);

    // Post-grace replay revokes refresh token family
    let after_grace = t0 + 200 + REFRESH_GRACE_WINDOW_MS + 1;
    assert!(matches!(
        peek_auth_code(db.conn(), &px.id, "px-code-1", after_grace, pepper).unwrap(),
        AuthCodeLookup::ReplayRevoked
    ));
    assert!(
        consume_auth_code(db.conn(), &px.id, "px-code-1", after_grace, pepper)
            .unwrap()
            .is_none()
    );
    assert!(list_refresh_tokens(db.conn(), &px.id).unwrap().is_empty());

    // DCR pruning deletes oldest idle tokenless clients only
    let idle_ms = 7 * 24 * 60 * 60 * 1000i64;
    let old_ts = t0 - idle_ms - 1_000;
    let d1 = create_dynamic_client(
        db.conn(),
        &NewDynamicOAuthClient {
            workspace_id: &px.id,
            client_name: "Idle Proxy Client",
            redirect_uris: &["https://c1.example/cb".into()],
            grant_types: &["authorization_code".into()],
            response_types: &["code".into()],
            token_endpoint_auth_method: "none",
            client_secret_hash: None,
            scopes: &[],
            now: old_ts,
        },
    )
    .unwrap();
    let d2 = create_dynamic_client(
        db.conn(),
        &NewDynamicOAuthClient {
            workspace_id: &px.id,
            client_name: "Active Proxy Client",
            redirect_uris: &["https://c2.example/cb".into()],
            grant_types: &["authorization_code".into()],
            response_types: &["code".into()],
            token_endpoint_auth_method: "none",
            client_secret_hash: None,
            scopes: &[],
            now: old_ts,
        },
    )
    .unwrap();
    store_refresh_token(
        db.conn(),
        &NewRefreshToken {
            raw_token: "prt-d2",
            workspace_id: &px.id,
            client_id: &d2.client_id,
            user_id: 1,
            scopes: &[],
            resource: None,
            single_session: false,
            expires_at: t0 + crate::auth::DEFAULT_OAUTH_REFRESH_TTL_MS,
            now: t0,
            pepper,
        },
    )
    .unwrap();

    let pruned = prune_dynamic_clients(db.conn(), &px.id, t0, idle_ms, 16).unwrap();
    assert_eq!(pruned, 1);
    assert!(
        get_dynamic_client(db.conn(), &px.id, &d1.client_id)
            .unwrap()
            .is_none()
    );
    assert!(
        get_dynamic_client(db.conn(), &px.id, &d2.client_id)
            .unwrap()
            .is_some()
    );

    // Explicit delete revokes active refresh tokens and removes the DCR client (T-26.3).
    assert!(delete_dynamic_client(db.conn(), &px.id, &d2.client_id).unwrap());
    assert!(!delete_dynamic_client(db.conn(), &px.id, &d2.client_id).unwrap());
    assert!(
        get_dynamic_client(db.conn(), &px.id, &d2.client_id)
            .unwrap()
            .is_none()
    );
    assert!(list_refresh_tokens(db.conn(), &px.id).unwrap().is_empty());
}

#[test]
fn aud_t3_01_t3_02_delete_proxy_and_prune_clean_polymorphic_oauth_rows() {
    let db = test_db();
    let c = db.conn();
    c.execute(
        "INSERT INTO users (id, username, display_name, password_hash, created_at, updated_at)
             VALUES (1, 'admin', 'Admin', 'hash', 1, 1)",
        [],
    )
    .unwrap();
    let px = create_proxy(
        c,
        &NewProxyInstance {
            slug: Some("px-clean-t3".into()),
            title: "PX Clean T3".into(),
            description: String::new(),
            host: "127.0.0.1".into(),
            preferred_port: Some(19933),
            target_url: "https://upstream.example/mcp".into(),
            transport: "streamable".into(),
            timeout_ms: DEFAULT_TIMEOUT_MS,
            allow_localhost_target: false,
            auto_start: false,
        },
        1000,
    )
    .unwrap();

    let cli = create_dynamic_client(
        c,
        &NewDynamicOAuthClient {
            workspace_id: &px.id,
            client_name: "idle-client",
            redirect_uris: &["https://client.example/cb".into()],
            grant_types: &["authorization_code".into()],
            response_types: &["code".into()],
            token_endpoint_auth_method: "none",
            client_secret_hash: None,
            scopes: &[],
            now: 1000,
        },
    )
    .unwrap();
    c.execute(
            "INSERT INTO oauth_remembered_consents
               (target_kind, target_id, user_id, client_id, redirect_uri, resource, scopes_json, single_session, created_at, updated_at)
             VALUES ('proxy', ?1, 1, ?2, 'https://client.example/cb', '', '[]', 1, 1000, 1000)",
            params![&px.id, &cli.client_id],
        )
        .unwrap();
    c.execute(
            "INSERT INTO oauth_single_session_grants
               (target_kind, target_id, grant_subject, client_id, session_key, created_at, last_refreshed_at, last_seen, expires_at)
             VALUES ('proxy', ?1, 'sub-idle', ?2, 'sess-idle', 1000, 1000, 1000, 9999999)",
            params![&px.id, &cli.client_id],
        )
        .unwrap();

    // Pruning idle DCR client also cleans its remembered consent and single-session grant.
    let pruned = prune_dynamic_clients(c, &px.id, 10_000, 1_000, 10).unwrap();
    assert_eq!(pruned, 1);
    let rc_after_prune: i64 = c
            .query_row(
                "SELECT COUNT(*) FROM oauth_remembered_consents WHERE target_kind = 'proxy' AND target_id = ?1 AND client_id = ?2",
                params![&px.id, &cli.client_id],
                |r| r.get(0),
            )
            .unwrap();
    assert_eq!(rc_after_prune, 0);
    let ssg_after_prune: i64 = c
            .query_row(
                "SELECT COUNT(*) FROM oauth_single_session_grants WHERE target_kind = 'proxy' AND target_id = ?1 AND client_id = ?2",
                params![&px.id, &cli.client_id],
                |r| r.get(0),
            )
            .unwrap();
    assert_eq!(ssg_after_prune, 0);

    // Re-insert polymorphic rows for another client and delete the proxy itself.
    c.execute(
            "INSERT INTO oauth_remembered_consents
               (target_kind, target_id, user_id, client_id, redirect_uri, resource, scopes_json, single_session, created_at, updated_at)
             VALUES ('proxy', ?1, 1, 'cli-keep', 'https://client.example/cb', '', '[]', 1, 1000, 1000)",
            params![&px.id],
        )
        .unwrap();
    c.execute(
            "INSERT INTO oauth_single_session_grants
               (target_kind, target_id, grant_subject, client_id, session_key, created_at, last_refreshed_at, last_seen, expires_at)
             VALUES ('proxy', ?1, 'sub-keep', 'cli-keep', 'sess-keep', 1000, 1000, 1000, 9999999)",
            params![&px.id],
        )
        .unwrap();

    assert!(delete_proxy(c, &px.id).unwrap());
    let rc_after_del: i64 = c
            .query_row(
                "SELECT COUNT(*) FROM oauth_remembered_consents WHERE target_kind = 'proxy' AND target_id = ?1",
                params![&px.id],
                |r| r.get(0),
            )
            .unwrap();
    assert_eq!(rc_after_del, 0);
    let ssg_after_del: i64 = c
            .query_row(
                "SELECT COUNT(*) FROM oauth_single_session_grants WHERE target_kind = 'proxy' AND target_id = ?1",
                params![&px.id],
                |r| r.get(0),
            )
            .unwrap();
    assert_eq!(ssg_after_del, 0);
}

#[test]
fn as_d1_coordinated_mcp_mode_public_guard_and_token_scopes() {
    let db = test_db();
    let c = db.conn();
    let pepper = [0x33u8; 32];
    let px = create_proxy(
        c,
        &NewProxyInstance {
            slug: Some("px-coord-guard".into()),
            title: "Coordinated Guard".into(),
            description: String::new(),
            host: "127.0.0.1".into(),
            preferred_port: Some(19944),
            target_url: "https://upstream.example/mcp".into(),
            transport: "streamable".into(),
            timeout_ms: DEFAULT_TIMEOUT_MS,
            allow_localhost_target: false,
            auto_start: false,
        },
        1_000,
    )
    .unwrap();
    assert_eq!(px.mcp_mode, MCP_MODE_TRANSPARENT);

    // Invalid mcp_mode is rejected.
    let invalid = update_proxy(
        c,
        &px.id,
        &ProxyInstancePatch {
            mcp_mode: Some("invalid-mode".into()),
            ..Default::default()
        },
        1_100,
    )
    .unwrap_err();
    assert!(matches!(invalid, ProxyHubError::Invalid(_)));

    // Switch to coordinated + confirm_target_handles_auth=true still CANNOT allow public passthrough.
    let px_coord = update_proxy(
        c,
        &px.id,
        &ProxyInstancePatch {
            mcp_mode: Some(MCP_MODE_COORDINATED.into()),
            confirm_target_handles_auth: Some(true),
            ..Default::default()
        },
        1_200,
    )
    .unwrap();
    assert_eq!(px_coord.mcp_mode, MCP_MODE_COORDINATED);
    assert!(!proxy_allows_public_tunnel(c, &px_coord).unwrap());

    // Enabling bearer AND passthrough for public traffic is STILL rejected in coordinated mode.
    set_auth_methods(
        c,
        &px.id,
        &[
            ProxyAuthMethod {
                method: "passthrough".into(),
                applies_to: "all".into(),
                enabled: true,
                updated_at: 1_300,
            },
            ProxyAuthMethod {
                method: "bearer".into(),
                applies_to: "all".into(),
                enabled: true,
                updated_at: 1_300,
            },
        ],
        1_300,
    )
    .unwrap();
    assert!(!proxy_allows_public_tunnel(c, &px_coord).unwrap());

    // Restricting passthrough to local_only + bearer for public_only allows public tunnel.
    set_auth_methods(
        c,
        &px.id,
        &[
            ProxyAuthMethod {
                method: "passthrough".into(),
                applies_to: "local_only".into(),
                enabled: true,
                updated_at: 1_400,
            },
            ProxyAuthMethod {
                method: "bearer".into(),
                applies_to: "public_only".into(),
                enabled: true,
                updated_at: 1_400,
            },
        ],
        1_400,
    )
    .unwrap();
    assert!(proxy_allows_public_tunnel(c, &px_coord).unwrap());

    // Scoped proxy API tokens: default empty, explicit gh:write preserved across rotate, invalid rejected.
    let tok_default = create_token(c, &px.id, None, 1_500, &pepper).unwrap();
    assert!(tok_default.token.scopes.is_empty());
    assert!(!has_agent_support_scope(&tok_default.token.scopes));

    let bad_scope =
        create_token_with_scopes(c, &px.id, None, &["tickets:write".into()], 1_501, &pepper)
            .unwrap_err();
    assert!(matches!(bad_scope, ProxyHubError::Invalid(_)));

    let tok_scoped =
        create_token_with_scopes(c, &px.id, None, &["GH:WRITE".into()], 1_502, &pepper).unwrap();
    assert_eq!(tok_scoped.token.scopes, vec!["gh:write".to_string()]);
    assert!(has_agent_support_scope(&tok_scoped.token.scopes));

    let verified = verify_token(c, &px.id, &tok_scoped.plaintext, 1_510, &pepper).unwrap();
    assert_eq!(verified.scopes, vec!["gh:write".to_string()]);

    let rotated = rotate_token(c, &px.id, &tok_scoped.token.id, 1_520, &pepper).unwrap();
    assert_eq!(rotated.token.scopes, vec!["gh:write".to_string()]);
}

#[test]
fn map_db_distinguishes_duplicate_slug_from_check_constraint() {
    let db = test_db();
    let c = db.conn();
    let spec = NewProxyInstance {
        slug: Some("dup-check".into()),
        title: "Dup Check".into(),
        description: String::new(),
        host: "127.0.0.1".into(),
        preferred_port: None,
        target_url: format!("http://{}:{}/mcp", std::net::Ipv4Addr::LOCALHOST, 9121),
        transport: "streamable".into(),
        timeout_ms: DEFAULT_TIMEOUT_MS,
        allow_localhost_target: true,
        auto_start: false,
    };
    let px = create_proxy(c, &spec, 1_000).unwrap();

    let dup_err = create_proxy(c, &spec, 1_001).unwrap_err();
    assert!(matches!(dup_err, ProxyHubError::DuplicateSlug), "{dup_err}");

    let check_err = update_tunnel_status(c, &px.id, "pending", "pending", None, 1_002).unwrap_err();
    assert!(
        matches!(check_err, ProxyHubError::Db(DbError::Constraint)),
        "expected Db(Constraint), got {check_err:?}"
    );
}
