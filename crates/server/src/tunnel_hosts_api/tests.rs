use axum::Json;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use mcp_studio_core::proxy::SsrfPolicy;
use mcp_studio_storage::tunnels::{self, CloudflareGlobalSettings};
use serde_json::{Value, json};

use super::helpers::build_other_managed_item_json;
use crate::config::Config;
use crate::control;
use crate::control::now_ms;
use crate::http::SharedState;
use axum::body::{Body, to_bytes};
use axum::extract::{Path as AxPath, Query as AxQuery};
use axum::http::Request;
use axum::routing::{get, put};
use mcp_studio_core::DEFAULT_BIND_HOST;
use mcp_studio_storage::accounts;
use mcp_studio_storage::tunnels::{
    CF_REMOTE_OWNER_PROXY, CF_REMOTE_OWNER_WORKSPACE, CloudflareRemoteTunnelConfig,
};
use mcp_studio_storage::workspaces;
use std::sync::{Arc, Mutex};
use tower::ServiceExt;

fn loop_url(port: u16) -> String {
    format!("http://{DEFAULT_BIND_HOST}:{port}")
}

#[derive(Default)]
struct MockCfState {
    ingress_rules: Vec<Value>,
    dns_records: Vec<Value>,
    deleted_dns_ids: Vec<String>,
    put_config_calls: u32,
    dns_write_calls: u32,
}

async fn spawn_mock_cf(
    expected_token: String,
    initial: MockCfState,
) -> (String, Arc<Mutex<MockCfState>>) {
    let st = Arc::new(Mutex::new(initial));
    let st_c = st.clone();
    let tok_c = expected_token.clone();
    let app = axum::Router::new()
            .route(
                "/client/v4/user/tokens/verify",
                get({
                    let t = tok_c.clone();
                    move |h: HeaderMap| {
                        let t = t.clone();
                        async move {
                            let ok = h
                                .get("authorization")
                                .and_then(|v| v.to_str().ok())
                                .is_some_and(|v| v == format!("Bearer {t}"));
                            if ok {
                                Json(json!({ "success": true, "result": { "status": "active" } }))
                                    .into_response()
                            } else {
                                (
                                    StatusCode::UNAUTHORIZED,
                                    Json(json!({ "success": false, "errors": [{ "message": "bad token" }] })),
                                )
                                    .into_response()
                            }
                        }
                    }
                }),
            )
            .route(
                "/client/v4/user/tokens",
                get(|| async {
                    (
                        StatusCode::FORBIDDEN,
                        Json(json!({ "success": false, "errors": [{ "message": "forbidden" }] })),
                    )
                }),
            )
            .route(
                "/client/v4/accounts/{acc}/members",
                get(|| async {
                    (
                        StatusCode::FORBIDDEN,
                        Json(json!({ "success": false, "errors": [{ "message": "forbidden" }] })),
                    )
                }),
            )
            .route(
                "/client/v4/accounts/{acc}/workers/scripts",
                get(|| async {
                    (
                        StatusCode::FORBIDDEN,
                        Json(json!({ "success": false, "errors": [{ "message": "forbidden" }] })),
                    )
                }),
            )
            .route(
                "/client/v4/zones",
                get(|| async {
                    Json(json!({
                        "success": true,
                        "result": [{ "id": "zone_1", "name": "agentdev.web.id", "status": "active" }]
                    }))
                }),
            )
            .route(
                "/client/v4/accounts/{acc}/cfd_tunnel/{tun}/configurations",
                get({
                    let st = st_c.clone();
                    move || {
                        let st = st.clone();
                        async move {
                            let s = st.lock().unwrap();
                            Json(json!({
                                "success": true,
                                "result": {
                                    "source": "cloudflare",
                                    "config": { "ingress": s.ingress_rules }
                                }
                            }))
                        }
                    }
                })
                .put({
                    let st = st_c.clone();
                    move |Json(payload): Json<Value>| {
                        let st = st.clone();
                        async move {
                            let mut s = st.lock().unwrap();
                            s.put_config_calls += 1;
                            if let Some(arr) = payload
                                .get("config")
                                .and_then(|c| c.get("ingress"))
                                .and_then(Value::as_array)
                            {
                                s.ingress_rules = arr.clone();
                            }
                            Json(json!({
                                "success": true,
                                "result": { "config": { "ingress": s.ingress_rules } }
                            }))
                        }
                    }
                }),
            )
            .route(
                "/client/v4/zones/{zid}/dns_records",
                get({
                    let st = st_c.clone();
                    move |AxQuery(q): AxQuery<std::collections::HashMap<String, String>>| {
                        let st = st.clone();
                        async move {
                            let s = st.lock().unwrap();
                            let name_filter = q.get("name").cloned();
                            let filtered: Vec<Value> = s
                                .dns_records
                                .iter()
                                .filter(|r| match &name_filter {
                                    None => true,
                                    Some(n) => r
                                        .get("name")
                                        .and_then(Value::as_str)
                                        .is_some_and(|rn| rn.eq_ignore_ascii_case(n)),
                                })
                                .cloned()
                                .collect();
                            Json(json!({ "success": true, "result": filtered }))
                        }
                    }
                })
                .post({
                    let st = st_c.clone();
                    move |Json(payload): Json<Value>| {
                        let st = st.clone();
                        async move {
                            let mut s = st.lock().unwrap();
                            s.dns_write_calls += 1;
                            let id = format!("dns_{}", s.dns_write_calls);
                            let mut rec = payload;
                            rec["id"] = json!(id);
                            s.dns_records.push(rec.clone());
                            Json(json!({ "success": true, "result": rec }))
                        }
                    }
                }),
            )
            .route(
                "/client/v4/zones/{zid}/dns_records/{rid}",
                put({
                    let st = st_c.clone();
                    move |AxPath((_zid, rid)): AxPath<(String, String)>,
                          Json(payload): Json<Value>| {
                        let st = st.clone();
                        async move {
                            let mut s = st.lock().unwrap();
                            s.dns_write_calls += 1;
                            let mut rec = payload;
                            rec["id"] = json!(rid);
                            if let Some(pos) = s
                                .dns_records
                                .iter()
                                .position(|r| r.get("id").and_then(Value::as_str) == Some(&rid))
                            {
                                s.dns_records[pos] = rec.clone();
                            }
                            Json(json!({ "success": true, "result": rec }))
                        }
                    }
                })
                .delete({
                    let st = st_c.clone();
                    move |AxPath((_zid, rid)): AxPath<(String, String)>| {
                        let st = st.clone();
                        async move {
                            let mut s = st.lock().unwrap();
                            s.deleted_dns_ids.push(rid.clone());
                            s.dns_records
                                .retain(|r| r.get("id").and_then(Value::as_str) != Some(&rid));
                            Json(json!({ "success": true, "result": { "id": rid } }))
                        }
                    }
                })
                .patch({
                    let st = st_c.clone();
                    move |AxPath((_zid, rid)): AxPath<(String, String)>,
                          Json(payload): Json<Value>| {
                        let st = st.clone();
                        async move {
                            let mut s = st.lock().unwrap();
                            s.dns_write_calls += 1;
                            let mut updated = Value::Null;
                            if let Some(pos) = s
                                .dns_records
                                .iter()
                                .position(|r| r.get("id").and_then(Value::as_str) == Some(&rid))
                            {
                                let mut obj = s.dns_records[pos].clone();
                                if let (Some(dst), Some(src)) =
                                    (obj.as_object_mut(), payload.as_object())
                                {
                                    for (k, v) in src {
                                        dst.insert(k.clone(), v.clone());
                                    }
                                }
                                s.dns_records[pos] = obj.clone();
                                updated = obj;
                            }
                            Json(json!({ "success": true, "result": updated }))
                        }
                    }
                }),
            )
            .with_state(st);

    let bind_addr = format!("{DEFAULT_BIND_HOST}:0");
    let listener = tokio::net::TcpListener::bind(&bind_addr).await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}/client/v4"), st_c)
}

async fn setup_test_app() -> (std::path::PathBuf, SharedState, String, String, String) {
    let dir = std::env::temp_dir().join(format!(
        "mcp-studio-th-api-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let db_path = dir.join("test.db");
    let db = mcp_studio_storage::db::Db::open(&db_path).unwrap();
    mcp_studio_storage::db::migrate(&db, &db_path, &dir.join("backups"), 1).unwrap();
    let rt = crate::tools::ToolRuntime::new(db, 60_000);
    let cfg = Config {
        data_dir: Some(dir.clone()),
        control_plane_host: DEFAULT_BIND_HOST.into(),
        control_plane_port: 18787,
        trusted_dir_projects: vec![dir.clone()],
        ..Default::default()
    };
    let logger = Arc::new(crate::logging::Logger::new(crate::config::Level::Error));
    let state = crate::http::build_state(&cfg, &dir.to_string_lossy(), rt, None, logger);

    let h = accounts::hash_password("strong-pass-2026").unwrap();
    let (cookie, csrf, ws_id) = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        accounts::create_user(db.conn(), "admin", "Admin", &h, 10).unwrap();
        let t = accounts::new_token();
        let c = accounts::new_token();
        let th = accounts::token_hash(&t);
        let ch = accounts::token_hash(&c);
        accounts::insert_session(
            db.conn(),
            &accounts::NewSession {
                token_hash: &th,
                csrf_hash: &ch,
                user_id: 1,
                now: now_ms(),
                expires_at: now_ms() + 3_600_000,
                ip: Some(DEFAULT_BIND_HOST),
                user_agent: None,
            },
        )
        .unwrap();
        let ws = workspaces::create(
            db.conn(),
            &workspaces::NewWorkspace {
                slug: "alpha-ws".into(),
                title: "Alpha WS".into(),
                description: String::new(),
                project_dir: dir.to_string_lossy().into_owned(),
                host: DEFAULT_BIND_HOST.into(),
                preferred_port: Some(19100),
                mcp_name: "alpha".into(),
                mcp_version: "0.1.0".into(),
                mcp_instructions: String::new(),
                auth_mode: "bearer".into(),
                auto_start: false,
                symbol_source: "auto".into(),
                ignored_paths_json: "[]".into(),
            },
            100,
        )
        .unwrap();
        let mut ws_cf =
            CloudflareRemoteTunnelConfig::default_for(CF_REMOTE_OWNER_WORKSPACE, &ws.id);
        ws_cf.subdomain = Some("alpha".into());
        ws_cf.zone_name = Some("agentdev.web.id".into());
        tunnels::upsert_cf_remote_config(db.conn(), &ws_cf, 100).unwrap();
        (format!("mcp_studio_session={t}"), c, ws.id)
    };
    (dir, state, cookie, csrf, ws_id)
}

async fn send_json(
    app: &axum::Router,
    method: &str,
    uri: &str,
    cookie: &str,
    csrf: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let host_hdr = format!("{DEFAULT_BIND_HOST}:18787");
    let mut req = Request::builder()
        .method(method)
        .uri(uri)
        .header("host", host_hdr)
        .header("cookie", cookie);
    if let Some(c) = csrf {
        req = req.header("x-csrf-token", c);
    }
    let payload = if let Some(b) = body {
        req = req.header("content-type", "application/json");
        Body::from(b.to_string())
    } else {
        Body::empty()
    };
    let res = app
        .clone()
        .oneshot(req.body(payload).unwrap())
        .await
        .unwrap();
    let status = res.status();
    let bytes = to_bytes(res.into_body(), 2 * 1024 * 1024).await.unwrap();
    let val: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, val)
}

#[tokio::test]
async fn f41_t41_2_tunnel_hosts_crud_filter_sync_ownership_cleanup_and_orphan() {
    let cf_token = "cf_scoped_tok_tunnel_host_test";
    let ext_svc = loop_url(4000);
    let orphan_svc = loop_url(4099);
    let grafana_svc = loop_url(3000);
    let initial = MockCfState {
        ingress_rules: vec![
            json!({ "hostname": "blog.agentdev.web.id", "service": ext_svc }),
            json!({ "hostname": "orphan.agentdev.web.id", "service": orphan_svc }),
            json!({ "service": "http_status:404" }),
        ],
        dns_records: vec![
            json!({
                "id": "dns_ext_1",
                "type": "CNAME",
                "name": "blog.agentdev.web.id",
                "content": "tun_global_1.cfargotunnel.com",
                "proxied": true,
                "ttl": 1,
                "comment": "external manual app"
            }),
            json!({
                "id": "dns_orphan_1",
                "type": "CNAME",
                "name": "orphan.agentdev.web.id",
                "content": "tun_global_1.cfargotunnel.com",
                "proxied": true,
                "ttl": 1,
                "comment": "managed-by:mcp-studio:tunnel_host:th-deleted-999"
            }),
        ],
        ..Default::default()
    };
    let (mock_base, mock_state) = spawn_mock_cf(cf_token.into(), initial).await;
    let (dir, state, cookie, csrf, ws_id) = setup_test_app().await;
    let dev_policy = SsrfPolicy {
        allow_private_dev: true,
    };
    *mcp_studio_core::lock(&state.control.cf_test_endpoint) = Some((mock_base, dev_policy));

    let app = control::router(state.clone());

    // Configure global Cloudflare credentials.
    let (st, global_res) = send_json(
        &app,
        "PUT",
        "/api/v1/system/cloudflare",
        &cookie,
        Some(&csrf),
        Some(json!({
            "account_id": "acc_global_1",
            "tunnel_id": "tun_global_1",
            "api_token": cf_token
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{global_res}");

    // Reject missing CSRF on create.
    let (st, _) = send_json(
        &app,
        "POST",
        "/api/v1/tunnel-hosts",
        &cookie,
        None,
        Some(json!({
            "label": "No CSRF",
            "origin_port": 3000
        })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Reject missing port, port 0, non-loopback origin_host, and invalid scope.
    let (st, body) = send_json(
        &app,
        "POST",
        "/api/v1/tunnel-hosts",
        &cookie,
        Some(&csrf),
        Some(json!({
            "label": "Missing Port",
            "origin_host": DEFAULT_BIND_HOST
        })),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(body["error"]["code"], "invalid_origin_port");

    let (st, body) = send_json(
        &app,
        "POST",
        "/api/v1/tunnel-hosts",
        &cookie,
        Some(&csrf),
        Some(json!({
            "label": "LAN Origin",
            "origin_host": "192.168.1.25",
            "origin_port": 3000
        })),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(body["error"]["code"], "invalid_origin_host");

    let (st, body) = send_json(
        &app,
        "GET",
        "/api/v1/tunnel-hosts?scope=external",
        &cookie,
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"]["code"], "invalid_scope");

    // Reject collisions with external route (`blog`) and existing workspace (`alpha`).
    let (st, body) = send_json(
        &app,
        "POST",
        "/api/v1/tunnel-hosts",
        &cookie,
        Some(&csrf),
        Some(json!({
            "label": "Collision Ext",
            "subdomain": "blog",
            "zone_name": "agentdev.web.id",
            "zone_id": "zone_1",
            "origin_host": DEFAULT_BIND_HOST,
            "origin_port": 3000
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"]["code"], "external_resource_protected");

    let (st, body) = send_json(
        &app,
        "POST",
        "/api/v1/tunnel-hosts",
        &cookie,
        Some(&csrf),
        Some(json!({
            "label": "Collision WS",
            "subdomain": "alpha",
            "zone_name": "agentdev.web.id",
            "zone_id": "zone_1",
            "origin_host": DEFAULT_BIND_HOST,
            "origin_port": 3000
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"]["code"], "external_resource_protected");

    // Create a valid standalone tunnel host.
    let (st, created) = send_json(
        &app,
        "POST",
        "/api/v1/tunnel-hosts",
        &cookie,
        Some(&csrf),
        Some(json!({
            "label": "Grafana Local",
            "description": "Local dashboard",
            "subdomain": "grafana",
            "zone_name": "agentdev.web.id",
            "zone_id": "zone_1",
            "origin_scheme": "http",
            "origin_host": DEFAULT_BIND_HOST,
            "origin_port": 3000,
            "connect_timeout_secs": 45
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{created}");
    assert!(!created.to_string().contains(cf_token));
    let th_id = created["data"]["id"].as_str().unwrap().to_string();
    let expected_comment = format!("managed-by:mcp-studio:tunnel_host:{th_id}");
    assert_eq!(created["data"]["managed_dns_comment"], expected_comment);
    assert_eq!(created["data"]["effective_service_url"], grafana_svc);

    // Default list returns ONLY tunnel_host entries (no workspace, no external).
    let (st, list_default) =
        send_json(&app, "GET", "/api/v1/tunnel-hosts", &cookie, None, None).await;
    assert_eq!(st, StatusCode::OK, "{list_default}");
    assert_eq!(list_default["data"]["scope"], "tunnel_host");
    let def_items = list_default["data"]["items"].as_array().unwrap();
    assert_eq!(def_items.len(), 1);
    assert_eq!(def_items[0]["owner_type"], "tunnel_host");
    assert!(!list_default.to_string().contains("blog.agentdev.web.id"));

    // `scope=all_managed` includes tunnel_host + workspace, excludes external (`blog`).
    let (st, list_all) = send_json(
        &app,
        "GET",
        "/api/v1/tunnel-hosts?scope=all_managed",
        &cookie,
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{list_all}");
    let all_items = list_all["data"]["items"].as_array().unwrap();
    assert_eq!(all_items.len(), 2);
    assert!(
        all_items
            .iter()
            .any(|i| i["owner_type"] == "tunnel_host" && i["readonly"] == false)
    );
    assert!(
        all_items
            .iter()
            .any(|i| i["owner_type"] == "workspace" && i["readonly"] == true)
    );
    assert!(!list_all.to_string().contains("blog.agentdev.web.id"));

    // Zones endpoint excludes external routes.
    let (st, zones_res) = send_json(
        &app,
        "GET",
        "/api/v1/tunnel-hosts/zones",
        &cookie,
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{zones_res}");
    let zroutes = zones_res["data"]["routes"].as_array().unwrap();
    assert!(zroutes.iter().all(|r| r["ownership"] != "external"));
    assert!(zroutes.iter().any(|r| {
        r["hostname"] == "orphan.agentdev.web.id" && r["ownership"] == "mcp_studio_orphan"
    }));

    // Sync creates DNS CNAME tagged with tunnel_host comment and preserves sibling rules.
    let (st, sync_res) = send_json(
        &app,
        "POST",
        &format!("/api/v1/tunnel-hosts/{th_id}/sync"),
        &cookie,
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{sync_res}");
    assert_eq!(sync_res["data"]["item"]["last_sync_status"], "synced");
    {
        let ms = mock_state.lock().unwrap();
        let dns_rec = ms
            .dns_records
            .iter()
            .find(|r| r["name"] == "grafana.agentdev.web.id")
            .unwrap();
        assert_eq!(dns_rec["comment"], expected_comment);
        assert_eq!(dns_rec["type"], "CNAME");
        assert!(
            ms.ingress_rules
                .iter()
                .any(|r| r["hostname"] == "blog.agentdev.web.id")
        );
        assert!(ms.ingress_rules.iter().any(|r| {
            r["hostname"] == "grafana.agentdev.web.id" && r["service"] == grafana_svc
        }));
        assert_eq!(
            ms.ingress_rules.last().unwrap()["service"],
            "http_status:404"
        );
    }

    // Workspace route inventory recognizes `tunnel_host` as managed `mcp_studio_other`.
    let (st, ws_zones) = send_json(
        &app,
        "GET",
        &format!("/api/v1/workspaces/{ws_id}/tunnel/cloudflare/zones"),
        &cookie,
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{ws_zones}");
    let th_route = ws_zones["data"]["routes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["hostname"] == "grafana.agentdev.web.id")
        .unwrap();
    assert_eq!(th_route["ownership"], "mcp_studio_other");
    assert_eq!(
        th_route["owner_label"],
        "MCP Studio (Tunnel Host: Grafana Local)"
    );

    // Workspace PUT colliding with tunnel_host is rejected.
    let (st, col_ws) = send_json(
        &app,
        "PUT",
        &format!("/api/v1/workspaces/{ws_id}/tunnel/cloudflare"),
        &cookie,
        Some(&csrf),
        Some(json!({
            "subdomain": "grafana",
            "zone_name": "agentdev.web.id",
            "zone_id": "zone_1",
            "origin_host": DEFAULT_BIND_HOST
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{col_ws}");
    assert_eq!(col_ws["error"]["code"], "external_resource_protected");

    // PUT updates port & disables host -> sync rejected while disabled.
    let (st, upd) = send_json(
        &app,
        "PUT",
        &format!("/api/v1/tunnel-hosts/{th_id}"),
        &cookie,
        Some(&csrf),
        Some(json!({
            "label": "Grafana Updated",
            "enabled": false,
            "subdomain": "grafana",
            "zone_name": "agentdev.web.id",
            "zone_id": "zone_1",
            "origin_host": DEFAULT_BIND_HOST,
            "origin_port": 3001
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{upd}");
    assert_eq!(upd["data"]["effective_port"], 3001);
    assert_eq!(upd["data"]["last_sync_status"], "synced");

    let (st, dis_sync) = send_json(
        &app,
        "POST",
        &format!("/api/v1/tunnel-hosts/{th_id}/sync"),
        &cookie,
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{dis_sync}");
    assert_eq!(dis_sync["error"]["code"], "tunnel_host_disabled");

    // Cleanup orphan rejects external (`blog`) and removes genuine orphan (`orphan`).
    let (st, ext_cl) = send_json(
        &app,
        "POST",
        "/api/v1/tunnel-hosts/cleanup-orphan",
        &cookie,
        Some(&csrf),
        Some(json!({ "hostname": "blog.agentdev.web.id", "zone_id": "zone_1" })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{ext_cl}");
    assert_eq!(ext_cl["error"]["code"], "route_not_orphan");

    let (st, orp_cl) = send_json(
        &app,
        "POST",
        "/api/v1/tunnel-hosts/cleanup-orphan",
        &cookie,
        Some(&csrf),
        Some(json!({ "hostname": "orphan.agentdev.web.id", "zone_id": "zone_1" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{orp_cl}");
    assert_eq!(orp_cl["data"]["dns_action"], "deleted");

    // DELETE cleans up remote DNS + ingress and removes local DB rows without affecting external/ws.
    let (st, del_res) = send_json(
        &app,
        "DELETE",
        &format!("/api/v1/tunnel-hosts/{th_id}"),
        &cookie,
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{del_res}");
    assert_eq!(del_res["data"]["deleted"], true);
    assert_eq!(del_res["data"]["cloudflare_cleanup"]["status"], "ok");
    assert_eq!(
        del_res["data"]["cloudflare_cleanup"]["dns_action"],
        "deleted"
    );
    assert_eq!(
        del_res["data"]["cloudflare_cleanup"]["ingress_action"],
        "removed"
    );
    {
        let ms = mock_state.lock().unwrap();
        assert!(
            !ms.ingress_rules
                .iter()
                .any(|r| r["hostname"] == "grafana.agentdev.web.id")
        );
        assert!(
            ms.ingress_rules
                .iter()
                .any(|r| r["hostname"] == "blog.agentdev.web.id")
        );
    }

    // Confirm local rows gone and audit events recorded without token leak.
    let (st, _) = send_json(
        &app,
        "GET",
        &format!("/api/v1/tunnel-hosts/{th_id}"),
        &cookie,
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    let (st, audit_res) = send_json(&app, "GET", "/api/v1/audit", &cookie, None, None).await;
    assert_eq!(st, StatusCode::OK);
    let audit_str = audit_res.to_string();
    assert!(!audit_str.contains(cf_token));
    for action in [
        "tunnel_host.create",
        "tunnel_host.update",
        "tunnel_host.sync",
        "tunnel_host.delete",
        "tunnel.cloudflare_remote.cleanup_orphan",
    ] {
        assert!(audit_str.contains(action), "missing audit action {action}");
    }

    // Global Cloudflare status payload also recognizes tunnel_host rows cleanly.
    let (st, gcf) = send_json(
        &app,
        "GET",
        "/api/v1/system/cloudflare",
        &cookie,
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{gcf}");

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn build_other_managed_item_propagates_db_errors_instead_of_masking_as_missing() {
    let empty_conn = rusqlite::Connection::open_in_memory().unwrap();
    let global = CloudflareGlobalSettings {
        account_id: None,
        tunnel_id: None,
        updated_at: 0,
    };

    for owner_type in [CF_REMOTE_OWNER_WORKSPACE, CF_REMOTE_OWNER_PROXY] {
        let cf = CloudflareRemoteTunnelConfig::default_for(owner_type, "missing-id");
        let err = build_other_managed_item_json(&empty_conn, None, None, &cf, &global, false)
            .expect_err("DB read error must not be masked as missing row");
        let resp = err.into_response();
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    // Valid schema with genuinely absent row still falls back to owner_id without error.
    let dir = std::env::temp_dir().join(format!(
        "mcp-studio-th-missing-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let db_path = dir.join("test.db");
    let db = mcp_studio_storage::db::Db::open(&db_path).unwrap();
    mcp_studio_storage::db::migrate(&db, &db_path, &dir.join("backups"), 1).unwrap();
    let cf_ws = CloudflareRemoteTunnelConfig::default_for(CF_REMOTE_OWNER_WORKSPACE, "ws-gone");
    let Ok(item) =
        build_other_managed_item_json(db.conn(), Some(9911), None, &cf_ws, &global, false)
    else {
        panic!("expected fallback item for absent workspace row");
    };
    assert_eq!(item["owner_name"], "ws-gone");
    assert_eq!(item["enabled"], false);
    assert_eq!(item["effective_port"], 9911);
    std::fs::remove_dir_all(&dir).ok();
}
