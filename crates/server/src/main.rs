//! Entry point Fase 0 (T-0.1..T-0.6):
//!   1. load config (default → file → env → CLI) + validasi
//!   2. logging terstruktur
//!   3. SQLite: open WAL + migration runner + backup pra-migrasi
//!   4. secret service: master key (env → file 0600 → create)
//!   5. control plane :8787 dengan GET /healthz (tanpa auth)
//!   6. MCP listener :9845 dengan POST /mcp initialize (JSON-RPC 2.0)
//!
//! DoD Fase 0: binary start, jawab initialize, tolak config tidak valid,
//! migrasi berjalan dengan backup.

mod config;
mod http;
mod logging;
mod mcp;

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

    // --help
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

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime gagal dibuat");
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
    // Fase 0: AEAD siap dipakai; tabel secrets datang dengan migrasi F3.
    drop(master_key);

    // state + routers
    let state = http::build_state(&cfg);

    let control_addr = config::bind_address(&cfg.control_plane_host, cfg.control_plane_port)
        .expect("control plane bind address tidak valid");
    let mcp_addr =
        config::bind_address(&cfg.mcp_host, cfg.mcp_port).expect("mcp bind address tidak valid");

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

    let control_app: Router = http::control_router().with_state(state.clone());
    let mcp_app: Router = http::mcp_router().with_state(state);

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

    // Control plane dan data plane berjalan paralel; proses mati bersama.
    tokio::select! {
        r = axum::serve(control_listener, control_app) => {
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

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}
