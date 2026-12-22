use std::path::PathBuf;

use axum::body::Body;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::Response;

use super::handlers::handle_upload_with_quota;
use super::helpers::audit_raw_asset;
use super::*;
use crate::config::{Config, Level};
use crate::control;
use crate::control::now_ms;
use crate::http::SharedState;
use crate::http::build_state;
use crate::logging::Logger;
use crate::raw_assets::{self, DEFAULT_WORKSPACE_QUOTA_BYTES};
use crate::tools::ToolRuntime;
use axum::Router;
use axum::extract::ConnectInfo;
use axum::http::{Method, Request};
use http_body_util::BodyExt;
use mcp_studio_storage::db::Db;
use mcp_studio_storage::workspaces;
use mcp_studio_storage::workspaces::NewWorkspace;
use serde_json::Value;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tower::ServiceExt;

const CP_HOST: &str = "127.0.0.1:8787";

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "mcp-raw-assets-api-{tag}-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn build_minimal_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut central = Vec::new();
    for (name, payload) in entries {
        let local_offset = buf.len() as u32;
        let nb = name.as_bytes();
        buf.extend_from_slice(&[0x50, 0x4B, 0x03, 0x04]);
        buf.extend_from_slice(&20_u16.to_le_bytes());
        buf.extend_from_slice(&0_u16.to_le_bytes());
        buf.extend_from_slice(&0_u16.to_le_bytes());
        buf.extend_from_slice(&0_u16.to_le_bytes());
        buf.extend_from_slice(&0_u16.to_le_bytes());
        buf.extend_from_slice(&0_u32.to_le_bytes());
        buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        buf.extend_from_slice(&(nb.len() as u16).to_le_bytes());
        buf.extend_from_slice(&0_u16.to_le_bytes());
        buf.extend_from_slice(nb);
        buf.extend_from_slice(payload);

        central.extend_from_slice(&[0x50, 0x4B, 0x01, 0x02]);
        central.extend_from_slice(&20_u16.to_le_bytes());
        central.extend_from_slice(&20_u16.to_le_bytes());
        central.extend_from_slice(&0_u16.to_le_bytes());
        central.extend_from_slice(&0_u16.to_le_bytes());
        central.extend_from_slice(&0_u16.to_le_bytes());
        central.extend_from_slice(&0_u16.to_le_bytes());
        central.extend_from_slice(&0_u32.to_le_bytes());
        central.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        central.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        central.extend_from_slice(&(nb.len() as u16).to_le_bytes());
        central.extend_from_slice(&0_u16.to_le_bytes());
        central.extend_from_slice(&0_u16.to_le_bytes());
        central.extend_from_slice(&0_u16.to_le_bytes());
        central.extend_from_slice(&0_u16.to_le_bytes());
        central.extend_from_slice(&0_u32.to_le_bytes());
        central.extend_from_slice(&local_offset.to_le_bytes());
        central.extend_from_slice(nb);
    }
    let cd_offset = buf.len() as u32;
    let cd_size = central.len() as u32;
    buf.extend_from_slice(&central);
    buf.extend_from_slice(&[0x50, 0x4B, 0x05, 0x06]);
    buf.extend_from_slice(&0_u16.to_le_bytes());
    buf.extend_from_slice(&0_u16.to_le_bytes());
    buf.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    buf.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    buf.extend_from_slice(&cd_size.to_le_bytes());
    buf.extend_from_slice(&cd_offset.to_le_bytes());
    buf.extend_from_slice(&0_u16.to_le_bytes());
    buf
}

async fn setup_fixture(
    tag: &str,
    max_body_bytes: usize,
) -> (
    PathBuf,
    PathBuf,
    SharedState,
    Router,
    String,
    String,
    String,
) {
    let data_dir = temp_dir(&format!("{tag}-data"));
    let proj_dir = temp_dir(&format!("{tag}-proj"));
    let db_path = data_dir.join("test.db");
    let db = Db::open(&db_path).unwrap();
    mcp_studio_storage::db::migrate(&db, &db_path, &data_dir.join("backups"), 1).unwrap();
    let ws = workspaces::create(
        db.conn(),
        &NewWorkspace {
            slug: format!("raw-ws-{tag}"),
            title: "Raw Assets WS".into(),
            description: String::new(),
            project_dir: proj_dir.to_string_lossy().into_owned(),
            host: mcp_studio_core::DEFAULT_BIND_HOST.into(),
            preferred_port: None,
            mcp_name: "raw-assets-ws".into(),
            mcp_version: "0.1.0".into(),
            mcp_instructions: String::new(),
            auth_mode: "bearer".into(),
            auto_start: false,
            symbol_source: "auto".into(),
            ignored_paths_json: "[]".into(),
        },
        10,
    )
    .unwrap();

    let rt = ToolRuntime::new(db, 60_000);
    let cfg = Config {
        max_body_bytes,
        ..Config::default()
    };
    let state = build_state(
        &cfg,
        &data_dir.to_string_lossy(),
        rt,
        Some("tok-raw-api"),
        Arc::new(Logger::new(Level::Error)),
    );
    let app = control::router(state.clone());

    let mut setup_req = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/setup")
        .header(header::HOST, CP_HOST)
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-setup-token", "tok-raw-api")
        .body(Body::from(
            json!({
                "username": "operator",
                "display_name": "Operator",
                "password": "strong-raw-assets-password-2026"
            })
            .to_string(),
        ))
        .unwrap();
    setup_req
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 45001))));
    let setup_res = app.clone().oneshot(setup_req).await.unwrap();
    assert_eq!(setup_res.status(), StatusCode::CREATED);
    let cookie_val = setup_res
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let body = setup_res.into_body().collect().await.unwrap().to_bytes();
    let j: Value = serde_json::from_slice(&body).unwrap();
    let csrf = j["data"]["csrf_token"].as_str().unwrap().to_string();

    (data_dir, proj_dir, state, app, ws.id, cookie_val, csrf)
}

async fn read_bytes(res: Response) -> Vec<u8> {
    res.into_body().collect().await.unwrap().to_bytes().to_vec()
}

async fn read_json(res: Response) -> Value {
    let b = read_bytes(res).await;
    serde_json::from_slice(&b).unwrap()
}

fn count_tmp_files(proj_dir: &std::path::Path, cat: &str) -> usize {
    let dir = proj_dir.join(".knowledges/raw-assets").join(cat);
    if !dir.is_dir() {
        return 0;
    }
    std::fs::read_dir(dir)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| {
            e.file_name()
                .to_str()
                .is_some_and(raw_assets::is_tmp_upload_name)
        })
        .count()
}

#[tokio::test]
async fn t42_2_upload_list_etag_rename_delete_csrf_audit_and_sse() {
    let (data_dir, proj_dir, state, app, ws_id, cookie, csrf) =
        setup_fixture("crud", 1024 * 1024).await;
    let mut sse_rx = state.control.subscribe_events();

    // 1. Unauthenticated request rejected with 401.
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/api/v1/workspaces/{ws_id}/raw-assets"))
                .header(header::HOST, CP_HOST)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    // 2. Mutations require CSRF token.
    let png = b"\x89PNG\r\n\x1a\nhello-image-bytes".to_vec();
    let no_csrf = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "/api/v1/workspaces/{ws_id}/raw-assets?category=images&filename=logo.png"
                ))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .body(Body::from(png.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(no_csrf.status(), StatusCode::FORBIDDEN);
    assert_eq!(read_json(no_csrf).await["error"]["code"], "csrf_invalid");

    // 3. Valid upload with X-Asset-Sha256 succeeds (201) + emits SSE.
    let png_sha = hex::encode(Sha256::digest(&png));
    let up = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "/api/v1/workspaces/{ws_id}/raw-assets?category=images&filename=logo.png"
                ))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header("x-asset-sha256", &png_sha)
                .header(header::CONTENT_TYPE, "application/octet-stream")
                .body(Body::from(png.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(up.status(), StatusCode::CREATED);
    let up_j = read_json(up).await;
    assert_eq!(
        up_j["data"]["path"],
        ".knowledges/raw-assets/images/logo.png"
    );
    assert_eq!(up_j["data"]["sha256"], png_sha);
    let ev = sse_rx.try_recv().unwrap();
    assert_eq!(ev.0, "workspace.raw_assets_updated");
    assert!(ev.1.contains("\"upload\""));

    // 4. Default conflict returns 409 duplicate_asset.
    let dup = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "/api/v1/workspaces/{ws_id}/raw-assets?category=images&filename=logo.png"
                ))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .body(Body::from(png.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dup.status(), StatusCode::CONFLICT);
    assert_eq!(read_json(dup).await["error"]["code"], "duplicate_asset");

    // 5. on_conflict=rename produces logo-1.png; overwrite replaces logo.png.
    let ren_up = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "/api/v1/workspaces/{ws_id}/raw-assets?category=images&filename=logo.png&on_conflict=rename"
                ))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .body(Body::from(png.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ren_up.status(), StatusCode::CREATED);
    assert_eq!(read_json(ren_up).await["data"]["filename"], "logo-1.png");

    let ov_up = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "/api/v1/workspaces/{ws_id}/raw-assets?category=images&filename=logo.png&on_conflict=overwrite"
                ))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .body(Body::from(png.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ov_up.status(), StatusCode::CREATED);

    // 6. Malformed or mismatched X-Asset-Sha256 rejected with 422.
    let bad_sha = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "/api/v1/workspaces/{ws_id}/raw-assets?category=images&filename=badsha.png"
                ))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header("x-asset-sha256", "not-hex")
                .body(Body::from(png.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_sha.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // 7. GET list returns items, quota (250 MiB), limits, extractors, AND default strict CSP.
    let list_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/api/v1/workspaces/{ws_id}/raw-assets?category=images"
                ))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list_res.status(), StatusCode::OK);
    assert_eq!(list_res.headers().get("x-frame-options").unwrap(), "DENY");
    assert_eq!(
        list_res.headers().get(header::CACHE_CONTROL).unwrap(),
        "no-store"
    );
    let list_j = read_json(list_res).await;
    assert_eq!(list_j["data"]["items"].as_array().unwrap().len(), 2);
    assert_eq!(list_j["data"]["quota_bytes"], DEFAULT_WORKSPACE_QUOTA_BYTES);
    assert!(
        list_j["data"]["limits_by_category"]["videos"]
            .as_u64()
            .unwrap()
            > 0
    );
    assert!(list_j["data"]["extractors"]["pdftotext"].is_boolean());

    // 8. Conditional GET /content with If-None-Match returns 304.
    let etag = format!("\"{png_sha}\"");
    let nm = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/api/v1/workspaces/{ws_id}/raw-assets/content?path=.knowledges/raw-assets/images/logo.png"
                ))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header(header::IF_NONE_MATCH, &etag)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(nm.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(nm.headers().get(header::ETAG).unwrap(), etag.as_str());

    // 9. PATCH rename succeeds, extension mismatch fails, DELETE removes file.
    let bad_patch = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri(format!("/api/v1/workspaces/{ws_id}/raw-assets"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "path": ".knowledges/raw-assets/images/logo-1.png",
                        "new_filename": "evil.js"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_patch.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

    let patch_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri(format!("/api/v1/workspaces/{ws_id}/raw-assets"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "path": ".knowledges/raw-assets/images/logo-1.png",
                        "new_filename": "banner.png"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(patch_ok.status(), StatusCode::OK);
    assert_eq!(
        read_json(patch_ok).await["data"]["asset"]["filename"],
        "banner.png"
    );

    let del = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(format!(
                    "/api/v1/workspaces/{ws_id}/raw-assets?path=.knowledges/raw-assets/images/banner.png"
                ))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del.status(), StatusCode::OK);
    assert!(
        !proj_dir
            .join(".knowledges/raw-assets/images/banner.png")
            .exists()
    );

    // 10. Audit log recorded upload, rename, and delete with workspace_id and without raw bytes.
    let actions: Vec<(String, Option<String>, String)> = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let mut stmt = conn
            .conn()
            .prepare("SELECT action, workspace_id, metadata_json FROM audit_log WHERE action LIKE 'raw_asset.%' ORDER BY created_at ASC")
            .unwrap();
        stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    };
    let action_names: Vec<&str> = actions.iter().map(|(a, _, _)| a.as_str()).collect();
    assert!(action_names.contains(&"raw_asset.upload"));
    assert!(action_names.contains(&"raw_asset.rename"));
    assert!(action_names.contains(&"raw_asset.delete"));
    for (_, logged_ws, meta) in &actions {
        assert_eq!(logged_ws.as_deref(), Some(ws_id.as_str()));
        assert!(!meta.contains("hello-image-bytes"));
    }

    mcp_studio_core::remove_temp_dir(&data_dir);
    mcp_studio_core::remove_temp_dir(&proj_dir);
}

#[tokio::test]
async fn t42_2_streaming_bypass_limits_quota_and_tmp_cleanup() {
    // Set global DefaultBodyLimit to 64 KiB to prove ONLY POST /raw-assets disables it.
    let (data_dir, proj_dir, state, app, ws_id, cookie, csrf) =
        setup_fixture("stream", 64 * 1024).await;

    // 1. 128 KiB SVG upload (> 64 KiB global max_body) succeeds via streaming.
    let mut svg_128k = b"<svg xmlns=\"http://www.w3.org/2000/svg\"><!-- ".to_vec();
    svg_128k.extend(vec![b'a'; 128 * 1024]);
    svg_128k.extend_from_slice(b" --></svg>");
    let ok_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "/api/v1/workspaces/{ws_id}/raw-assets?category=svgs&filename=big-ok.svg"
                ))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .body(Body::from(svg_128k))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_res.status(), StatusCode::CREATED);

    // 2. PATCH JSON > 64 KiB is STILL rejected by global DefaultBodyLimit.
    let big_patch = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri(format!("/api/v1/workspaces/{ws_id}/raw-assets"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(format!(
                    "{{\"path\":\"{}\",\"new_filename\":\"x.svg\"}}",
                    "a".repeat(80 * 1024)
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(big_patch.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // 3. SVG > 2 MiB rejected with 413 payload_too_large and leaves zero .upload-*.tmp.
    let mut svg_over = b"<svg>".to_vec();
    svg_over.extend(vec![b'z'; raw_assets::MAX_SVG_BYTES as usize + 10]);
    let too_big = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "/api/v1/workspaces/{ws_id}/raw-assets?category=svgs&filename=huge.svg"
                ))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .body(Body::from(svg_over))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(too_big.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(
        read_json(too_big).await["error"]["code"],
        "payload_too_large"
    );
    assert_eq!(count_tmp_files(&proj_dir, "svgs"), 0);

    // 4. Quota exceeded returns 413 quota_exceeded and cleans up temp files.
    let mut headers = HeaderMap::new();
    headers.insert(header::COOKIE, HeaderValue::from_str(&cookie).unwrap());
    headers.insert("x-csrf-token", HeaderValue::from_str(&csrf).unwrap());
    let err = handle_upload_with_quota(
        &state,
        &ws_id,
        &headers,
        UploadAssetQuery {
            category: "images".into(),
            filename: "quota.png".into(),
            on_conflict: None,
        },
        Body::from(b"\x89PNG\r\n\x1a\n1234567890".to_vec()),
        16,
    )
    .await
    .unwrap_err();
    assert_eq!(err.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(err.code(), "quota_exceeded");
    assert_eq!(count_tmp_files(&proj_dir, "images"), 0);

    // 5. Spoofed PNG and denied .exe return 422 / 415 with zero orphan .tmp files.
    let spoof = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "/api/v1/workspaces/{ws_id}/raw-assets?category=images&filename=spoof.png"
                ))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .body(Body::from(b"definitely-not-a-png".to_vec()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(spoof.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(read_json(spoof).await["error"]["code"], "invalid_asset");
    assert_eq!(count_tmp_files(&proj_dir, "images"), 0);

    let exe = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "/api/v1/workspaces/{ws_id}/raw-assets?category=raws&filename=bad.exe"
                ))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .body(Body::from(b"MZ".to_vec()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(exe.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    assert_eq!(count_tmp_files(&proj_dir, "raws"), 0);

    mcp_studio_core::remove_temp_dir(&data_dir);
    mcp_studio_core::remove_temp_dir(&proj_dir);
}

#[tokio::test]
async fn t42_2_range_requests_and_category_security_headers() {
    let (data_dir, proj_dir, _state, app, ws_id, cookie, csrf) =
        setup_fixture("range", 1024 * 1024).await;

    // Upload MP4 (4096+ bytes), HTML, SVG, XLSX.
    let mut mp4 = b"\x00\x00\x00\x14ftypisom\x00\x00\x02\x00".to_vec();
    for i in 0..4096_u32 {
        mp4.push((i % 251) as u8);
    }
    let html = b"<!doctype html><html><body><script>alert(1)</script></body></html>".to_vec();
    let svg = b"<svg xmlns=\"http://www.w3.org/2000/svg\"><script/></svg>".to_vec();
    let xlsx = build_minimal_zip(&[
        ("[Content_Types].xml", b"<Types/>"),
        ("xl/workbook.xml", b"<workbook/>"),
    ]);

    for (cat, name, payload) in [
        ("videos", "demo.mp4", mp4.clone()),
        ("html", "mock.html", html.clone()),
        ("svgs", "icon.svg", svg.clone()),
        ("raws", "sheet.xlsx", xlsx.clone()),
    ] {
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!(
                        "/api/v1/workspaces/{ws_id}/raw-assets?category={cat}&filename={name}"
                    ))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::from(payload))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            res.status(),
            StatusCode::CREATED,
            "upload failed for {name}"
        );
    }

    // 1. Valid Range: bytes=0-1023 -> 206 exact slice.
    let r1 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/api/v1/workspaces/{ws_id}/raw-assets/content?path=.knowledges/raw-assets/videos/demo.mp4"
                ))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header(header::RANGE, "bytes=0-1023")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(r1.headers().get(header::ACCEPT_RANGES).unwrap(), "bytes");
    assert_eq!(
        r1.headers().get(header::CONTENT_RANGE).unwrap(),
        &format!("bytes 0-1023/{}", mp4.len())
    );
    assert_eq!(
        r1.headers().get("x-content-type-options").unwrap(),
        "nosniff"
    );
    let slice = read_bytes(r1).await;
    assert_eq!(slice.len(), 1024);
    assert_eq!(slice, mp4[0..1024]);

    // 2. Suffix range: bytes=-64 -> last 64 bytes.
    let r_tail = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/api/v1/workspaces/{ws_id}/raw-assets/content?path=.knowledges/raw-assets/videos/demo.mp4"
                ))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header(header::RANGE, "bytes=-64")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_tail.status(), StatusCode::PARTIAL_CONTENT);
    let tail_bytes = read_bytes(r_tail).await;
    assert_eq!(tail_bytes, mp4[mp4.len() - 64..]);

    // 3. Invalid ranges return 416.
    for bad_range in ["bytes=999999-", "bytes=50-10", "bytes=abc"] {
        let r_bad = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!(
                        "/api/v1/workspaces/{ws_id}/raw-assets/content?path=.knowledges/raw-assets/videos/demo.mp4"
                    ))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header(header::RANGE, bad_range)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            r_bad.status(),
            StatusCode::RANGE_NOT_SATISFIABLE,
            "range {bad_range}"
        );
        assert_eq!(
            r_bad.headers().get(header::CONTENT_RANGE).unwrap(),
            &format!("bytes */{}", mp4.len())
        );
    }

    // 4. HTML sandbox preview vs download=1.
    let h_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/api/v1/workspaces/{ws_id}/raw-assets/content?path=.knowledges/raw-assets/html/mock.html"
                ))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(h_res.status(), StatusCode::OK);
    let h_csp = h_res
        .headers()
        .get("content-security-policy")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(h_csp.contains("sandbox"));
    assert!(!h_csp.contains("allow-scripts"));
    assert_eq!(
        h_res.headers().get("x-frame-options").unwrap(),
        "SAMEORIGIN"
    );
    assert!(h_res.headers().get(header::CONTENT_DISPOSITION).is_none());

    let h_dl = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/api/v1/workspaces/{ws_id}/raw-assets/content?path=.knowledges/raw-assets/html/mock.html&download=1"
                ))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(h_dl.headers().get("x-frame-options").unwrap(), "DENY");
    assert_eq!(
        h_dl.headers().get(header::CONTENT_DISPOSITION).unwrap(),
        "attachment; filename=\"mock.html\""
    );

    // 5. SVG has CSP sandbox + DENY framing.
    let s_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/api/v1/workspaces/{ws_id}/raw-assets/content?path=.knowledges/raw-assets/svgs/icon.svg"
                ))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let s_csp = s_res
        .headers()
        .get("content-security-policy")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(s_csp.contains("sandbox"));
    assert_eq!(s_res.headers().get("x-frame-options").unwrap(), "DENY");
    assert_eq!(
        s_res.headers().get("cross-origin-resource-policy").unwrap(),
        "same-origin"
    );

    // 6. Office (.xlsx) forces Content-Disposition: attachment.
    let x_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/api/v1/workspaces/{ws_id}/raw-assets/content?path=.knowledges/raw-assets/raws/sheet.xlsx"
                ))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        x_res.headers().get(header::CONTENT_DISPOSITION).unwrap(),
        "attachment; filename=\"sheet.xlsx\""
    );

    mcp_studio_core::remove_temp_dir(&data_dir);
    mcp_studio_core::remove_temp_dir(&proj_dir);
}

#[tokio::test]
async fn t42_2_isolation_extract_video_frame_and_memory_pressure() {
    let (data_dir, proj_a, state, app, ws_a, cookie, csrf) =
        setup_fixture("iso", 1024 * 1024).await;
    let proj_b = temp_dir("iso-proj-b");
    let ws_b = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        workspaces::create(
            conn.conn(),
            &NewWorkspace {
                slug: "raw-ws-iso-b".into(),
                title: "Raw Assets WS B".into(),
                description: String::new(),
                project_dir: proj_b.to_string_lossy().into_owned(),
                host: mcp_studio_core::DEFAULT_BIND_HOST.into(),
                preferred_port: None,
                mcp_name: "raw-assets-ws-b".into(),
                mcp_version: "0.1.0".into(),
                mcp_instructions: String::new(),
                auth_mode: "bearer".into(),
                auto_start: false,
                symbol_source: "auto".into(),
                ignored_paths_json: "[]".into(),
            },
            11,
        )
        .unwrap()
        .id
    };

    // Upload note.txt (with multibyte UTF-8) and doc.xlsx to ws_a.
    let text_body = "Halo éé dunia raw-assets!";
    let up = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "/api/v1/workspaces/{ws_a}/raw-assets?category=raws&filename=note.txt"
                ))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .body(Body::from(text_body.as_bytes().to_vec()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(up.status(), StatusCode::CREATED);

    let xlsx = build_minimal_zip(&[
        ("[Content_Types].xml", b"<Types/>"),
        ("xl/workbook.xml", b"<workbook/>"),
    ]);
    let up_x = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "/api/v1/workspaces/{ws_a}/raw-assets?category=raws&filename=doc.xlsx"
                ))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .body(Body::from(xlsx))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(up_x.status(), StatusCode::CREATED);

    // D21: ws_b cannot read or delete ws_a's asset.
    let cross_get = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/api/v1/workspaces/{ws_b}/raw-assets/content?path=.knowledges/raw-assets/raws/note.txt"
                ))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cross_get.status(), StatusCode::NOT_FOUND);

    let trav = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/api/v1/workspaces/{ws_a}/raw-assets/content?path=.knowledges/raw-assets/raws/../../secret.txt"
                ))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(trav.status(), StatusCode::FORBIDDEN);

    // Extract paginated UTF-8 text (offset=6 lands inside 'é' at bytes 5..7, must advance cleanly).
    let ext_txt = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/api/v1/workspaces/{ws_a}/raw-assets/extract?path=.knowledges/raw-assets/raws/note.txt&offset=6&limit=6"
                ))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ext_txt.status(), StatusCode::OK);
    let ej = read_json(ext_txt).await;
    assert_eq!(ej["data"]["extractor_available"], true);
    assert_eq!(ej["data"]["truncated"], true);
    assert!(ej["data"]["text"].as_str().unwrap().starts_with('é'));

    // Extract on minimal .xlsx now runs via T-42.3 extractor (extractor_available=true).
    let ext_x = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/api/v1/workspaces/{ws_a}/raw-assets/extract?path=.knowledges/raw-assets/raws/doc.xlsx"
                ))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ext_x.status(), StatusCode::OK);
    let xj = read_json(ext_x).await;
    assert_eq!(xj["data"]["extractor_available"], true);
    assert_eq!(xj["data"]["total_pages"], 0);

    // video-frame validates params and non-video category.
    let bad_vf = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/api/v1/workspaces/{ws_a}/raw-assets/video-frame?path=.knowledges/raw-assets/raws/note.txt&at_sec=-1"
                ))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_vf.status(), StatusCode::BAD_REQUEST);

    let wrong_cat = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/api/v1/workspaces/{ws_a}/raw-assets/video-frame?path=.knowledges/raw-assets/raws/note.txt&max_width=640"
                ))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wrong_cat.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // Under ResourceGovernor L3 survival_freeze, streaming content sheds with 503 memory_pressure.
    const MIB: u64 = 1024 * 1024;
    state.runtime.governor.update_host_metrics(
        mcp_studio_core::resources::HostMetricsSnapshot {
            mem_total_bytes: 1_000 * MIB,
            mem_available_bytes: 10 * MIB,
            self_rss_bytes: 15 * MIB,
            cgroup_limit_bytes: None,
            psi_mem_some10: Some(35.0),
            psi_mem_full10: Some(20.0),
            psi_cpu_some10: Some(60.0),
            cpu_cores: 8,
        },
        5_000,
    );
    let p_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/api/v1/workspaces/{ws_a}/raw-assets/content?path=.knowledges/raw-assets/raws/note.txt"
                ))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(p_res.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(p_res.headers().get("retry-after").is_some());
    assert_eq!(read_json(p_res).await["error"]["code"], "memory_pressure");

    mcp_studio_core::remove_temp_dir(&data_dir);
    mcp_studio_core::remove_temp_dir(&proj_a);
    mcp_studio_core::remove_temp_dir(&proj_b);
}

#[tokio::test]
async fn t42_3_extract_api_docx_xlsx_sheet_and_video_frame_endpoint() {
    let (data_dir, proj_dir, _state, app, ws_id, cookie, csrf) =
        setup_fixture("t42-3", 1024 * 1024).await;

    let docx = build_minimal_zip(&[
        ("[Content_Types].xml", b"<Types/>"),
        (
            "word/document.xml",
            b"<w:document><w:body><w:p><w:r><w:t>API DOCX Text</w:t></w:r></w:p></w:body></w:document>",
        ),
    ]);
    let xlsx = build_minimal_zip(&[
        ("[Content_Types].xml", b"<Types/>"),
        (
            "xl/workbook.xml",
            br#"<workbook><sheets><sheet name="Summary" r:id="rId1"/></sheets></workbook>"#,
        ),
        (
            "xl/_rels/workbook.xml.rels",
            br#"<Relationships><Relationship Id="rId1" Target="worksheets/sheet1.xml"/></Relationships>"#,
        ),
        (
            "xl/worksheets/sheet1.xml",
            br#"<worksheet><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>Revenue</t></is></c><c r="B1"><v>99</v></c></row></sheetData></worksheet>"#,
        ),
    ]);

    for (name, bytes) in [("spec.docx", docx), ("report.xlsx", xlsx)] {
        let up = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!(
                        "/api/v1/workspaces/{ws_id}/raw-assets?category=raws&filename={name}"
                    ))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::from(bytes))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(up.status(), StatusCode::CREATED);
    }

    let docx_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/api/v1/workspaces/{ws_id}/raw-assets/extract?path=.knowledges/raw-assets/raws/spec.docx"
                ))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(docx_res.status(), StatusCode::OK);
    let dj = read_json(docx_res).await;
    assert_eq!(dj["data"]["extractor_available"], true);
    assert_eq!(dj["data"]["text"], "API DOCX Text");

    let xlsx_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/api/v1/workspaces/{ws_id}/raw-assets/extract?path=.knowledges/raw-assets/raws/report.xlsx&sheet=Summary"
                ))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(xlsx_res.status(), StatusCode::OK);
    let xj = read_json(xlsx_res).await;
    assert_eq!(xj["data"]["sheet"], "Summary");
    assert_eq!(xj["data"]["text"], "Revenue	99");

    // If ffmpeg exists on host, test real /video-frame returning image/jpeg with CSP headers.
    let path_var = std::env::var_os("PATH");
    if let Some(ffmpeg) = raw_assets::find_executable_on_path(path_var.as_deref(), "ffmpeg") {
        let sample_mp4 = proj_dir.join("gen.mp4");
        let st = std::process::Command::new(&ffmpeg)
            .args([
                "-hide_banner",
                "-loglevel",
                "error",
                "-f",
                "lavfi",
                "-i",
                "color=c=blue:s=160x120:d=1",
                "-c:v",
                "mpeg4",
                "-pix_fmt",
                "yuv420p",
                "-y",
            ])
            .arg(&sample_mp4)
            .status()
            .unwrap();
        assert!(st.success());
        let mp4_bytes = std::fs::read(&sample_mp4).unwrap();
        let up_v = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!(
                        "/api/v1/workspaces/{ws_id}/raw-assets?category=videos&filename=demo.mp4"
                    ))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::from(mp4_bytes))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(up_v.status(), StatusCode::CREATED);

        let vf = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!(
                        "/api/v1/workspaces/{ws_id}/raw-assets/video-frame?path=.knowledges/raw-assets/videos/demo.mp4&at_sec=0.1&max_width=128"
                    ))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(vf.status(), StatusCode::OK);
        assert_eq!(
            vf.headers().get(header::CONTENT_TYPE).unwrap(),
            "image/jpeg"
        );
        assert_eq!(
            vf.headers().get("x-content-type-options").unwrap(),
            "nosniff"
        );
        assert_eq!(
            vf.headers().get(header::CACHE_CONTROL).unwrap(),
            "private, max-age=60"
        );
        let jpeg = read_bytes(vf).await;
        assert!(jpeg.starts_with(&[0xFF, 0xD8, 0xFF]));
    }

    mcp_studio_core::remove_temp_dir(&data_dir);
    mcp_studio_core::remove_temp_dir(&proj_dir);
}

#[tokio::test]
async fn audit_raw_asset_increments_persist_errors_on_failure() {
    let (data_dir, proj_dir, state, _app, ws_id, _cookie, _csrf) =
        setup_fixture("audit-err", 1024 * 1024).await;
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        conn.conn()
            .execute_batch(
                "CREATE TRIGGER block_audit_insert
                 BEFORE INSERT ON audit_log
                 BEGIN
                   SELECT RAISE(ABORT, 'simulated audit failure');
                 END;",
            )
            .unwrap();
    }
    let before = state
        .runtime
        .metrics
        .persist_errors
        .load(std::sync::atomic::Ordering::Relaxed);
    audit_raw_asset(
        &state,
        1,
        &ws_id,
        "raw_asset.upload",
        json!({ "workspace_id": ws_id }),
        now_ms(),
    );
    let after = state
        .runtime
        .metrics
        .persist_errors
        .load(std::sync::atomic::Ordering::Relaxed);
    assert_eq!(after, before + 1);

    mcp_studio_core::remove_temp_dir(&data_dir);
    mcp_studio_core::remove_temp_dir(&proj_dir);
}

#[tokio::test]
async fn f42b_git_config_endpoint_and_extract_cache_hit() {
    let (data_dir, proj_dir, _state, app, ws_id, cookie, csrf) =
        setup_fixture("f42b-api", 1024 * 1024).await;

    // Upload a small RTF document so extraction runs without external host binaries.
    let rtf = br"{\rtf1\ansi Hello F42b Cache!}";
    let upload = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "/api/v1/workspaces/{ws_id}/raw-assets?category=raws&filename=note.rtf"
                ))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .body(Body::from(&rtf[..]))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(upload.status(), StatusCode::CREATED);

    let ext1 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/api/v1/workspaces/{ws_id}/raw-assets/extract?path=.knowledges/raw-assets/raws/note.rtf"
                ))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ext1.status(), StatusCode::OK);
    let body1: Value = serde_json::from_slice(&read_bytes(ext1).await).unwrap();
    assert_eq!(body1["data"]["cache_hit"], false);
    assert!(
        body1["data"]["text"]
            .as_str()
            .unwrap_or("")
            .contains("Hello F42b Cache!")
    );

    let ext2 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/api/v1/workspaces/{ws_id}/raw-assets/extract?path=.knowledges/raw-assets/raws/note.rtf"
                ))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ext2.status(), StatusCode::OK);
    let body2: Value = serde_json::from_slice(&read_bytes(ext2).await).unwrap();
    assert_eq!(body2["data"]["cache_hit"], true);

    // Git config endpoint enforces CSRF and rejects invalid mode.
    let no_csrf = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/workspaces/{ws_id}/raw-assets/git-config"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"mode":"gitignore"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(no_csrf.status(), StatusCode::FORBIDDEN);

    let bad_mode = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/workspaces/{ws_id}/raw-assets/git-config"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"mode":"unknown"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_mode.status(), StatusCode::BAD_REQUEST);

    let gi1 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/workspaces/{ws_id}/raw-assets/git-config"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"mode":"gitignore"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(gi1.status(), StatusCode::OK);
    let gi1_body: Value = serde_json::from_slice(&read_bytes(gi1).await).unwrap();
    assert_eq!(gi1_body["data"]["changed"], true);
    assert_eq!(gi1_body["data"]["file"], ".gitignore");
    assert!(
        std::fs::read_to_string(proj_dir.join(".gitignore"))
            .unwrap()
            .contains(".knowledges/raw-assets/videos/")
    );

    let gi2 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/workspaces/{ws_id}/raw-assets/git-config"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"mode":"gitignore"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(gi2.status(), StatusCode::OK);
    let gi2_body: Value = serde_json::from_slice(&read_bytes(gi2).await).unwrap();
    assert_eq!(gi2_body["data"]["changed"], false);

    let lfs = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/workspaces/{ws_id}/raw-assets/git-config"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"mode":"git_lfs"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(lfs.status(), StatusCode::OK);
    assert!(
        std::fs::read_to_string(proj_dir.join(".gitattributes"))
            .unwrap()
            .contains("filter=lfs")
    );

    mcp_studio_core::remove_temp_dir(&data_dir);
    mcp_studio_core::remove_temp_dir(&proj_dir);
}

#[tokio::test]
async fn raw_assets_enforce_project_dir_configured_and_trusted_dirs() {
    let data_dir = temp_dir("trust-data");
    let trusted_root = temp_dir("trust-root");
    let trusted_proj = trusted_root.join("ok-proj");
    std::fs::create_dir_all(&trusted_proj).unwrap();
    let untrusted_proj = temp_dir("trust-outside");

    let db_path = data_dir.join("test.db");
    let db = Db::open(&db_path).unwrap();
    mcp_studio_storage::db::migrate(&db, &db_path, &data_dir.join("backups"), 1).unwrap();

    let make_ws = |slug: &str, dir: &str| {
        workspaces::create(
            db.conn(),
            &NewWorkspace {
                slug: slug.into(),
                title: slug.into(),
                description: String::new(),
                project_dir: dir.into(),
                host: mcp_studio_core::DEFAULT_BIND_HOST.into(),
                preferred_port: None,
                mcp_name: slug.into(),
                mcp_version: "0.1.0".into(),
                mcp_instructions: String::new(),
                auth_mode: "bearer".into(),
                auto_start: false,
                symbol_source: "auto".into(),
                ignored_paths_json: "[]".into(),
            },
            10,
        )
        .unwrap()
        .id
    };
    let ws_empty = make_ws("ra-empty", "");
    let ws_outside = make_ws("ra-outside", &untrusted_proj.to_string_lossy());
    let ws_trusted = make_ws("ra-trusted", &trusted_proj.to_string_lossy());

    let rt = ToolRuntime::new_with_options(
        db,
        60_000,
        vec![0x42u8; 32],
        mcp_studio_storage::secrets::MasterKey::ephemeral([0x5Au8; 32], 1),
        vec![trusted_root.clone()],
    );
    let cfg = Config {
        trusted_dir_projects: vec![trusted_root.clone()],
        ..Config::default()
    };
    let state = build_state(
        &cfg,
        &data_dir.to_string_lossy(),
        rt,
        Some("tok-trust-api"),
        Arc::new(Logger::new(Level::Error)),
    );
    let app = control::router(state);

    let mut setup_req = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/setup")
        .header(header::HOST, CP_HOST)
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-setup-token", "tok-trust-api")
        .body(Body::from(
            json!({
                "username": "operator",
                "display_name": "Operator",
                "password": "strong-raw-assets-password-2026"
            })
            .to_string(),
        ))
        .unwrap();
    setup_req
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 45002))));
    let setup_res = app.clone().oneshot(setup_req).await.unwrap();
    assert_eq!(setup_res.status(), StatusCode::CREATED);
    let cookie = setup_res
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let csrf = read_json(setup_res).await["data"]["csrf_token"]
        .as_str()
        .unwrap()
        .to_string();

    // 1. Unconfigured (empty) project_dir: detail reports unconfigured & API returns 400.
    let d_empty = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/api/v1/workspaces/{ws_empty}"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(d_empty.status(), StatusCode::OK);
    let j_empty = read_json(d_empty).await;
    assert_eq!(j_empty["data"]["project_dir_configured"], false);
    assert_eq!(j_empty["data"]["project_dir_trusted"], false);
    assert!(j_empty["data"]["project_dir_trust_error"].is_null());

    let list_empty = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/api/v1/workspaces/{ws_empty}/raw-assets"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list_empty.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        read_json(list_empty).await["error"]["code"],
        "invalid_params"
    );

    let up_empty = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "/api/v1/workspaces/{ws_empty}/raw-assets?category=raws&filename=a.txt"
                ))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .body(Body::from("hello"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(up_empty.status(), StatusCode::BAD_REQUEST);
    assert_eq!(read_json(up_empty).await["error"]["code"], "invalid_params");

    // 2. Outside trusted_dir_projects: detail reports untrusted & API returns 403.
    let d_out = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/api/v1/workspaces/{ws_outside}"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(d_out.status(), StatusCode::OK);
    let j_out = read_json(d_out).await;
    assert_eq!(j_out["data"]["project_dir_configured"], true);
    assert_eq!(j_out["data"]["project_dir_trusted"], false);
    assert!(
        j_out["data"]["project_dir_trust_error"]
            .as_str()
            .unwrap()
            .contains("trusted_dir_projects")
    );

    let list_out = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/api/v1/workspaces/{ws_outside}/raw-assets"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list_out.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        read_json(list_out).await["error"]["code"],
        "untrusted_project_dir"
    );

    let up_out = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "/api/v1/workspaces/{ws_outside}/raw-assets?category=raws&filename=a.txt"
                ))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .body(Body::from("hello"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(up_out.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        read_json(up_out).await["error"]["code"],
        "untrusted_project_dir"
    );

    // 3. Inside trusted_dir_projects: detail reports trusted & list/upload succeed.
    let d_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/api/v1/workspaces/{ws_trusted}"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(d_ok.status(), StatusCode::OK);
    let j_ok = read_json(d_ok).await;
    assert_eq!(j_ok["data"]["project_dir_configured"], true);
    assert_eq!(j_ok["data"]["project_dir_trusted"], true);
    assert!(j_ok["data"]["project_dir_trust_error"].is_null());

    let list_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/api/v1/workspaces/{ws_trusted}/raw-assets"))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list_ok.status(), StatusCode::OK);

    let up_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "/api/v1/workspaces/{ws_trusted}/raw-assets?category=raws&filename=ok.txt"
                ))
                .header(header::HOST, CP_HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .body(Body::from("hello"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(up_ok.status(), StatusCode::CREATED);

    mcp_studio_core::remove_temp_dir(&data_dir);
    mcp_studio_core::remove_temp_dir(&trusted_root);
    mcp_studio_core::remove_temp_dir(&untrusted_proj);
}
