//! Entry point Fase 1 (T-0.x + T-1.x):
//!   1. load config (default → file → env → CLI) + validasi
//!   2. logging terstruktur
//!   3. SQLite: open WAL + migration runner + backup pra-migrasi
//!   4. secret service: master key (env → file 0600 → create)
//!   5. tool queue (T-1.2–T-1.4) + registry (T-1.1)
//!   6. control plane :8787 (healthz + metrics) + MCP listener :9845
//!
//! Zero unwrap/expect di kode produksi — ditegakkan lint (coding-rules.md).

#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

mod auth;
mod config;
mod control;
mod dashboard_oauth;
mod http;
mod lifecycle;
mod logging;
mod mcp;
mod observability;
mod proxy;
mod proxy_api;
mod tools;
mod tunnel;
mod tunnel_api;
mod workspaces_api;

use std::path::PathBuf;
use std::sync::Arc;

use axum::Router;
use tokio::net::TcpListener;

use config::EnvLookup;
use logging::{Logger, field, int_field};
use mcp_studio_storage::{db, secrets};

pub const VERSION: &str = "0.1.0";

fn main() {
    let owned_args: Vec<String> = std::env::args().skip(1).collect();

    if owned_args.iter().any(|a| a == "-h" || a == "--help") {
        print!("{USAGE}", USAGE = config::USAGE);
        return;
    }

    let env = EnvLookup::from_process();
    let mut diag = config::Diag::default();
    let cfg = match config::load(&owned_args, &env, &mut diag) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("mcp-studio: {e}: {}", diag.msg());
            std::process::exit(2);
        }
    };

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("mcp-studio: tokio runtime gagal dibuat: {e}");
            std::process::exit(2);
        }
    };
    rt.block_on(run(cfg, env));
}

async fn run(cfg: config::Config, env: EnvLookup) {
    let logger = Arc::new(Logger::new(cfg.log_level));
    let started_at = now_ms();

    // data dirs
    let data_dir = cfg.resolve_data_dir(&env);
    let backups_dir = data_dir.join("backups");
    if let Err(e) = std::fs::create_dir_all(&data_dir) {
        logger.error(
            "gagal membuat data_dir",
            &[
                field("path", &data_dir.to_string_lossy()),
                field("error", &e.to_string()),
            ],
        );
        std::process::exit(2);
    }
    if let Err(e) = std::fs::create_dir_all(&backups_dir) {
        logger.error(
            "gagal membuat backups dir",
            &[field("error", &e.to_string())],
        );
        std::process::exit(2);
    }

    // sqlite + migrasi
    let db_path: PathBuf = data_dir.join("mcp-studio.db");
    let database = match db::Db::open(&db_path) {
        Ok(d) => d,
        Err(e) => {
            logger.error(
                "SQLite gagal dibuka",
                &[
                    field("code", &e.to_string()),
                    field("path", &db_path.to_string_lossy()),
                ],
            );
            std::process::exit(2);
        }
    };

    let report = match db::migrate(&database, &db_path, &backups_dir, started_at) {
        Ok(r) => r,
        Err(e) => {
            logger.error("migrasi gagal", &[field("code", &e.to_string())]);
            std::process::exit(2);
        }
    };
    logger.info(
        "skema siap",
        &[
            int_field("from_version", i64::from(report.from_version)),
            int_field("to_version", i64::from(report.to_version)),
            int_field("applied", i64::from(report.applied)),
            field("backup", report.backup_path.as_deref().unwrap_or("")),
        ],
    );

    // Perintah CLI maintenance (F3a: T-3.3, T-3.12) berjalan tanpa menyalakan listener.
    match &cfg.command {
        config::CliCommand::Serve => {}
        config::CliCommand::StatusTui => {
            print!(
                "{}",
                observability::render_tui_snapshot(&database, started_at)
            );
            return;
        }
        config::CliCommand::ResetPassword { username } => {
            run_reset_password(&database, username, &env, started_at, &logger);
            return;
        }
        config::CliCommand::RotateMasterKey => {
            run_rotate_master_key(&database, &data_dir, &env, started_at, &logger);
            return;
        }
        config::CliCommand::ResetSecrets => {
            run_reset_secrets(&database, &data_dir, &env, started_at, &logger);
            return;
        }
    }

    // master key (nilai TIDAK pernah di-log)
    let master_key = match secrets::resolve_master_key(&data_dir, env.get("MCP_STUDIO_MASTER_KEY"))
    {
        Ok(k) => k,
        Err(e) => {
            logger.error("master key gagal", &[field("error", &e.to_string())]);
            std::process::exit(2);
        }
    };
    logger.info(
        "master key siap",
        &[
            field("source", master_key.source.label()),
            int_field("version", i64::from(master_key.version)),
        ],
    );
    // Pepper token workspace diturunkan dari master key (F3c) — bukan key itu
    // sendiri, agar tidak ada pemakaian ulang kunci.
    let token_pepper = mcp_studio_storage::auth::derive_pepper(&master_key.key[..]);

    // Rekonsiliasi runtime workspace & tunnel saat boot (F3b/F5: data-model.md §3).
    match mcp_studio_storage::workspaces::reconcile_runtime_on_boot(database.conn(), started_at) {
        Ok(0) => {}
        Ok(n) => logger.info(
            "rekonsiliasi runtime workspace saat boot",
            &[int_field("reset_to_stopped", n as i64)],
        ),
        Err(e) => logger.warn(
            "rekonsiliasi runtime workspace gagal",
            &[field("error", &e.to_string())],
        ),
    }
    if let Err(e) =
        mcp_studio_storage::tunnels::reconcile_runtime_on_boot(database.conn(), started_at)
    {
        logger.warn(
            "rekonsiliasi runtime tunnel gagal",
            &[field("error", &e.to_string())],
        );
    }

    // tool runtime + queue (T-1.1..T-1.4, F3b isolasi, F3d master_key)
    let runtime = tools::ToolRuntime::new_with_options(
        database,
        i64::from(cfg.mcp_timeout_ms),
        token_pepper,
        master_key,
        cfg.trusted_dir_projects.clone(),
    );
    runtime.start_queue();

    // setup token (F4a): hanya saat belum ada akun dan control plane aktif.
    let setup_token = if cfg.control_plane_enabled && control::setup_required(&runtime) {
        let t = control::new_setup_token();
        logger.info(
            "setup awal terbuka — masukkan setup token di dashboard",
            &[field("setup_token", &t)],
        );
        Some(t)
    } else {
        None
    };

    // state + routers
    let state = http::build_state(
        &cfg,
        &data_dir.to_string_lossy(),
        runtime,
        setup_token.as_deref(),
        logger.clone(),
    );
    // F7: jalankan listener workspace tambahan bertanda auto_start secara independen.
    state
        .control
        .supervisor
        .start_auto_workspaces(&state, started_at)
        .await;

    let mcp_addr = match config::bind_address(&cfg.mcp_host, cfg.mcp_port) {
        Ok(a) => a,
        Err(e) => {
            logger.error("mcp bind address tidak valid", &[field("error", &e)]);
            std::process::exit(2);
        }
    };
    let mcp_listener = match TcpListener::bind(mcp_addr).await {
        Ok(l) => l,
        Err(e) => {
            logger.error(
                "mcp listener gagal bind",
                &[
                    field("error", &e.to_string()),
                    field("addr", &mcp_addr.to_string()),
                ],
            );
            std::process::exit(2);
        }
    };
    let mcp_app: Router = http::mcp_router().with_state(state.clone());

    // Mode headless: control plane dimatikan, listener MCP tetap melayani.
    if !cfg.control_plane_enabled {
        logger.info(
            "mcp-studio berjalan (headless; control plane mati)",
            &[
                field("version", VERSION),
                field(
                    "mcp",
                    &mcp_listener
                        .local_addr()
                        .map(|a| a.to_string())
                        .unwrap_or_default(),
                ),
                field("data_dir", &data_dir.to_string_lossy()),
            ],
        );
        if let Err(e) = axum::serve(mcp_listener, mcp_app).await {
            logger.error("mcp listener berhenti", &[field("error", &e.to_string())]);
            std::process::exit(2);
        }
        return;
    }

    let control_addr = match config::bind_address(&cfg.control_plane_host, cfg.control_plane_port) {
        Ok(a) => a,
        Err(e) => {
            logger.error(
                "control plane bind address tidak valid",
                &[field("error", &e)],
            );
            std::process::exit(2);
        }
    };
    let control_listener = match TcpListener::bind(control_addr).await {
        Ok(l) => l,
        Err(e) => {
            logger.error(
                "control plane gagal bind",
                &[
                    field("error", &e.to_string()),
                    field("addr", &control_addr.to_string()),
                ],
            );
            std::process::exit(2);
        }
    };

    let control_app: Router = control::router(state);

    logger.info(
        "mcp-studio berjalan",
        &[
            field("version", VERSION),
            field(
                "control_plane",
                &control_listener
                    .local_addr()
                    .map(|a| a.to_string())
                    .unwrap_or_default(),
            ),
            field(
                "mcp",
                &mcp_listener
                    .local_addr()
                    .map(|a| a.to_string())
                    .unwrap_or_default(),
            ),
            field("data_dir", &data_dir.to_string_lossy()),
        ],
    );

    tokio::select! {
        r = axum::serve(
            control_listener,
            control_app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        ) => {
            if let Err(e) = r {
                logger.error("control plane berhenti", &[field("error", &e.to_string())]);
                std::process::exit(2);
            }
        }
        r = axum::serve(mcp_listener, mcp_app) => {
            if let Err(e) = r {
                logger.error("mcp listener berhenti", &[field("error", &e.to_string())]);
                std::process::exit(2);
            }
        }
    }
}

fn run_reset_password(
    database: &db::Db,
    username: &str,
    env: &EnvLookup,
    now: i64,
    logger: &Logger,
) {
    let password = match env.get("MCP_STUDIO_NEW_PASSWORD") {
        Some(p) if !p.is_empty() => p.to_string(),
        _ => {
            eprintln!("Masukkan password baru (minimal 12 karakter) lalu tekan Enter:");
            let mut line = String::new();
            if let Err(e) = std::io::stdin().read_line(&mut line) {
                logger.error(
                    "gagal membaca password dari stdin",
                    &[field("error", &e.to_string())],
                );
                std::process::exit(2);
            }
            line.trim_end_matches(['\r', '\n']).to_string()
        }
    };

    if !mcp_studio_storage::accounts::valid_password(&password) {
        logger.error(
            "password tidak memenuhi syarat keamanan (min 12 karakter, bukan sandi umum)",
            &[],
        );
        std::process::exit(2);
    }

    let hash = match mcp_studio_storage::accounts::hash_password(&password) {
        Ok(h) => h,
        Err(e) => {
            logger.error("hash password gagal", &[field("error", &e.to_string())]);
            std::process::exit(2);
        }
    };

    match mcp_studio_storage::accounts::reset_password_cli(database.conn(), username, &hash, now) {
        Ok(revoked) => {
            logger.info(
                "password akun berhasil direset via CLI",
                &[
                    field("username", username),
                    int_field("sessions_revoked", revoked as i64),
                ],
            );
        }
        Err(e) => {
            logger.error("reset password gagal", &[field("error", &e.to_string())]);
            std::process::exit(2);
        }
    }
}

fn run_rotate_master_key(
    database: &db::Db,
    data_dir: &std::path::Path,
    env: &EnvLookup,
    now: i64,
    logger: &Logger,
) {
    let current = match secrets::resolve_master_key(data_dir, env.get("MCP_STUDIO_MASTER_KEY")) {
        Ok(k) => k,
        Err(e) => {
            logger.error(
                "master key lama gagal dibaca",
                &[field("error", &e.to_string())],
            );
            std::process::exit(2);
        }
    };
    if current.source == secrets::KeySource::Env {
        logger.error(
            "rotasi master key otomatis hanya didukung untuk key berbasis file (<data_dir>/master.key)",
            &[],
        );
        std::process::exit(2);
    }

    let old_version = match secrets::current_key_version(database.conn()) {
        Ok(v) => v,
        Err(e) => {
            logger.error(
                "gagal membaca key_version",
                &[field("error", &e.to_string())],
            );
            std::process::exit(2);
        }
    };
    let new_version = old_version.saturating_add(1);
    let new_key = secrets::generate_key();

    let rotated = match secrets::rotate_all_secrets(
        database.conn(),
        &current.key,
        &new_key,
        new_version,
        now,
    ) {
        Ok(n) => n,
        Err(e) => {
            logger.error(
                "re-enkripsi secret gagal (rollback)",
                &[field("error", &e.to_string())],
            );
            std::process::exit(2);
        }
    };

    if let Err(e) = secrets::write_master_key_file(data_dir, &new_key) {
        logger.error(
            "gagal menulis file master key baru",
            &[field("error", &e.to_string())],
        );
        std::process::exit(2);
    }

    if let Err(e) = mcp_studio_storage::accounts::insert_audit(
        database.conn(),
        "cli",
        None,
        "secret.master_key_rotated",
        Some("secrets"),
        None,
        None,
        &format!(r#"{{"key_version":{new_version},"rotated":{rotated}}}"#),
        now,
    ) {
        logger.warn(
            "audit rotasi gagal ditulis",
            &[field("error", &e.to_string())],
        );
    }

    logger.info(
        "master key berhasil dirotasi",
        &[
            int_field("key_version", i64::from(new_version)),
            int_field("secrets_rotated", rotated as i64),
        ],
    );
}

fn run_reset_secrets(
    database: &db::Db,
    data_dir: &std::path::Path,
    env: &EnvLookup,
    now: i64,
    logger: &Logger,
) {
    let old_version = secrets::current_key_version(database.conn()).unwrap_or(1);
    let new_version = old_version.saturating_add(1);

    let cleared = match secrets::reset_all_secrets(database.conn(), new_version, now) {
        Ok(n) => n,
        Err(e) => {
            logger.error("reset secrets gagal", &[field("error", &e.to_string())]);
            std::process::exit(2);
        }
    };

    if env
        .get("MCP_STUDIO_MASTER_KEY")
        .is_none_or(|v| v.is_empty())
    {
        let new_key = secrets::generate_key();
        if let Err(e) = secrets::write_master_key_file(data_dir, &new_key) {
            logger.error(
                "gagal menulis master key baru",
                &[field("error", &e.to_string())],
            );
            std::process::exit(2);
        }
    }

    if let Err(e) = mcp_studio_storage::accounts::insert_audit(
        database.conn(),
        "cli",
        None,
        "secret.reset_all",
        Some("secrets"),
        None,
        None,
        &format!(r#"{{"key_version":{new_version},"cleared":{cleared}}}"#),
        now,
    ) {
        logger.warn(
            "audit reset secrets gagal ditulis",
            &[field("error", &e.to_string())],
        );
    }

    logger.info(
        "seluruh secret direset dan master key diperbarui",
        &[
            int_field("key_version", i64::from(new_version)),
            int_field("secrets_cleared", cleared as i64),
        ],
    );
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}
