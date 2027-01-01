//! Entry point Phase 1 (T-0.x + T-1.x):
//!   1. load config (default → file → env → CLI) + validation
//!   2. structured logging
//!   3. SQLite: open WAL + migration runner + pre-migration backup
//!   4. secret service: master key (env → file 0600 → create)
//!   5. tool queue (T-1.2–T-1.4) + registry (T-1.1)
//!   6. control plane :8787 (dashboard + workspace lifecycle; MCP listeners come from workspaces)
//!
//! Zero unwrap/expect in production code — enforced by lint (coding-rules.md).

#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

use std::path::PathBuf;
use std::sync::Arc;

use axum::Router;
use tokio::net::TcpListener;

use mcp_studio_server::config::EnvLookup;
use mcp_studio_server::logging::{Logger, field, int_field};
use mcp_studio_server::{
    VERSION, commands_api, config, control, http, observability, tls, tools, updater,
    workspaces_api,
};
use mcp_studio_storage::{db, secrets};

fn main() {
    let owned_args: Vec<String> = std::env::args().skip(1).collect();

    if owned_args.first().map(String::as_str) == Some("update")
        && owned_args[1..].iter().any(|a| a == "-h" || a == "--help")
    {
        print!("{USAGE}", USAGE = updater::UPDATE_USAGE);
        return;
    }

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

    // Dispatch maintenance commands that must run before Tokio and SQLite open.
    match &cfg.command {
        config::CliCommand::InstallService => {
            run_install_service(&cfg, &env);
            return;
        }
        config::CliCommand::UninstallService => {
            run_uninstall_service(&env);
            return;
        }
        config::CliCommand::Update(opts) => {
            let code = updater::run_update_cli(opts, cfg.data_dir.as_deref(), &env);
            std::process::exit(code);
        }
        _ => {}
    }

    #[cfg(windows)]
    if let Ok(exe_path) = std::env::current_exe() {
        updater::cleanup_windows_old_binary(&exe_path);
    }

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("mcp-studio: failed to create the tokio runtime: {e}");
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
    let logs_dir = data_dir.join("logs");
    if let Err(e) = std::fs::create_dir_all(&data_dir) {
        logger.error(
            "failed to create data_dir",
            &[
                field("path", &data_dir.to_string_lossy()),
                field("error", &e.to_string()),
            ],
        );
        std::process::exit(2);
    }
    if let Err(e) = std::fs::create_dir_all(&backups_dir) {
        logger.error(
            "failed to create backups dir",
            &[field("error", &e.to_string())],
        );
        std::process::exit(2);
    }
    logger.set_logs_dir(logs_dir);

    // sqlite + migrations
    let db_path: PathBuf = data_dir.join("mcp-studio.db");
    if matches!(cfg.command, config::CliCommand::ResetDevDb) {
        for suffix in ["", "-wal", "-shm"] {
            let p = PathBuf::from(format!("{}{}", db_path.to_string_lossy(), suffix));
            if p.exists()
                && let Err(e) = std::fs::remove_file(&p)
            {
                logger.error(
                    "failed to remove dev database file",
                    &[
                        field("path", &p.to_string_lossy()),
                        field("error", &e.to_string()),
                    ],
                );
                std::process::exit(2);
            }
        }
    }
    let mut database = match db::Db::open(&db_path) {
        Ok(d) => d,
        Err(e) => {
            logger.error(
                "failed to open SQLite",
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
            logger.error("migration failed", &[field("code", &e.to_string())]);
            std::process::exit(2);
        }
    };
    logger.info(
        "schema ready",
        &[
            int_field("from_version", i64::from(report.from_version)),
            int_field("to_version", i64::from(report.to_version)),
            int_field("applied", i64::from(report.applied)),
            field("backup", report.backup_path.as_deref().unwrap_or("")),
        ],
    );

    // CLI maintenance commands (F3a: T-3.3, T-3.12) run without starting the listener.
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
        config::CliCommand::ResetMfa { username } => {
            run_reset_mfa(&database, username, started_at, &logger);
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
        config::CliCommand::ResetDevDb => {
            logger.info(
                "dev database reset complete",
                &[
                    field("path", &db_path.to_string_lossy()),
                    field("schema_epoch", db::SCHEMA_EPOCH),
                    int_field("to_version", i64::from(report.to_version)),
                ],
            );
            return;
        }
        config::CliCommand::Backup { path } => {
            let inst_json = serde_json::json!({
                "control_plane_host": cfg.control_plane_host,
                "control_plane_port": cfg.control_plane_port,
                "tls_mode": cfg.control_plane_tls_mode.label(),
                "log_level": cfg.log_level.label(),
                "mcp_timeout_ms": cfg.mcp_timeout_ms,
                "max_body_bytes": cfg.max_body_bytes,
                "line_ending": cfg.line_ending.as_str(),
            });
            run_backup_cli(&database, path, inst_json, started_at, &logger);
            return;
        }
        config::CliCommand::Restore { path } => {
            run_restore_cli(
                &mut database,
                path,
                &data_dir,
                &backups_dir,
                &env,
                started_at,
                &logger,
            );
            return;
        }
        config::CliCommand::WorkspaceSyncExport { slug } => {
            run_workspace_sync_export_cli(
                &database,
                slug,
                &cfg.trusted_dir_projects,
                started_at,
                &logger,
            );
            return;
        }
        config::CliCommand::WorkspaceSyncApply { slug } => {
            run_workspace_sync_apply_cli(
                &database,
                slug,
                &cfg.trusted_dir_projects,
                started_at,
                &logger,
            );
            return;
        }
        config::CliCommand::ReplicationExport { path } => {
            let sync_key = cfg
                .replication_key
                .as_deref()
                .or_else(|| env.get("MCP_STUDIO_REPLICATION_KEY"));
            run_replication_export_cli(
                &database,
                path,
                sync_key,
                cfg.replication_machine_id.as_deref(),
                cfg.replication_since_ts,
                started_at,
                &logger,
            );
            return;
        }
        config::CliCommand::ReplicationApply { path } => {
            let sync_key = cfg
                .replication_key
                .as_deref()
                .or_else(|| env.get("MCP_STUDIO_REPLICATION_KEY"));
            run_replication_apply_cli(
                &database,
                path,
                sync_key,
                &cfg.replication_strategy,
                started_at,
                &logger,
            );
            return;
        }
        config::CliCommand::InstallService => {
            run_install_service(&cfg, &env);
            return;
        }
        config::CliCommand::UninstallService => {
            run_uninstall_service(&env);
            return;
        }
        config::CliCommand::Update(opts) => {
            let code = updater::run_update_cli(opts, cfg.data_dir.as_deref(), &env);
            std::process::exit(code);
        }
    }

    // master key (the value is NEVER logged)
    let master_key = match secrets::resolve_master_key(&data_dir, env.get("MCP_STUDIO_MASTER_KEY"))
    {
        Ok(k) => k,
        Err(e) => {
            logger.error("master key failure", &[field("error", &e.to_string())]);
            std::process::exit(2);
        }
    };
    logger.info(
        "master key ready",
        &[
            field("source", master_key.source.label()),
            int_field("version", i64::from(master_key.version)),
        ],
    );
    // Workspace token pepper is derived from the master key (F3c) — not from the key
    // itself, so there is no key reuse.
    let token_pepper = mcp_studio_storage::auth::derive_pepper(&master_key.key[..]);

    // Reconcile workspace & tunnel runtime on boot (F3b/F5: data-model.md §3).
    match mcp_studio_storage::workspaces::reconcile_runtime_on_boot(database.conn(), started_at) {
        Ok(0) => {}
        Ok(n) => logger.info(
            "workspace runtime reconciliation on boot",
            &[int_field("reset_to_stopped", n as i64)],
        ),
        Err(e) => logger.warn(
            "workspace runtime reconciliation failed",
            &[field("error", &e.to_string())],
        ),
    }
    if let Err(e) =
        mcp_studio_storage::tunnels::reconcile_runtime_on_boot(database.conn(), started_at)
    {
        logger.warn(
            "tunnel runtime reconciliation failed",
            &[field("error", &e.to_string())],
        );
    }
    if let Err(e) =
        mcp_studio_storage::proxy_hub::reconcile_runtime_on_boot(database.conn(), started_at)
    {
        logger.warn(
            "proxy hub runtime reconciliation failed",
            &[field("error", &e.to_string())],
        );
    }

    // Adaptive Resource Governor (F29 / D48): 75%-80% RAM ceilings & survival floor.
    let governor =
        match mcp_studio_core::resources::ResourceGovernor::new(cfg.resource_governor.clone()) {
            Ok(g) => Arc::new(g),
            Err(e) => {
                logger.error(
                    "invalid resource_governor configuration",
                    &[field("error", &e.to_string())],
                );
                std::process::exit(2);
            }
        };

    // Read-only WAL pool for parallel reads (T-PERF.3.1); fail closed if any reader fails to open.
    let read_pool = match mcp_studio_storage::read_pool::DbReadPool::open(
        &db_path,
        mcp_studio_storage::read_pool::DEFAULT_READ_POOL_SIZE,
        mcp_studio_storage::read_pool::DEFAULT_READER_CACHE_KB,
    ) {
        Ok(pool) => Some(Arc::new(pool)),
        Err(e) => {
            logger.error(
                "failed to open SQLite read pool",
                &[
                    field("code", &e.to_string()),
                    field("path", &db_path.to_string_lossy()),
                ],
            );
            std::process::exit(2);
        }
    };

    // tool runtime + queue (T-1.1..T-1.4, F3b isolation, F3d master_key, F29 governor)
    let runtime = tools::ToolRuntime::new_with_governor(
        database,
        i64::from(cfg.mcp_timeout_ms),
        token_pepper,
        master_key,
        cfg.trusted_dir_projects.clone(),
        governor,
        read_pool,
    );
    runtime.start_queue();
    match runtime.recover_durable_queue_on_boot(cfg.replay_policy) {
        Ok(rep) => {
            logger.info(
                "durable queue boot recovery completed",
                &[
                    field("replay_policy", rep.policy.as_str()),
                    int_field("requeued", rep.requeued as i64),
                    int_field("abandoned", rep.abandoned as i64),
                    int_field("exhausted", rep.exhausted as i64),
                ],
            );
        }
        Err(e) => {
            logger.warn(
                "durable queue boot recovery failed",
                &[
                    field("replay_policy", cfg.replay_policy.as_str()),
                    field("error", &e),
                ],
            );
        }
    }

    // setup token (F4a): only while there is no account yet.
    let setup_token = if control::setup_required(&runtime) {
        let t = control::new_setup_token();
        logger.info(
            "initial setup open — enter the setup token in the dashboard",
            &[field("setup_token", &t)],
        );
        let use_color = std::io::IsTerminal::is_terminal(&std::io::stderr())
            && std::env::var_os("NO_COLOR").is_none();
        eprintln!("\n{}\n", format_setup_token_block(&t, use_color));
        Some(t)
    } else {
        None
    };

    // state + routers
    runtime.set_journal_root(data_dir.join("buffers"));
    runtime.set_line_ending(cfg.line_ending);
    runtime.set_output_budgets(cfg.symbol_info_budget, cfg.default_max_tool_answer_chars);
    let state = http::build_state(
        &cfg,
        &data_dir.to_string_lossy(),
        runtime,
        setup_token.as_deref(),
        logger.clone(),
    );

    // Phase 29 (D48 / T-29.5): background OS resource sampler (2s) updating ResourceGovernor
    // and triggering cooperative reclaim when host RAM/CPU pressure rises.
    let resource_sampler_handle = {
        let st_res = state.clone();
        let log_res = logger.clone();
        mcp_studio_server::resources::spawn_resource_sampler(
            Arc::clone(&st_res.runtime.governor),
            mcp_studio_server::resources::DEFAULT_SAMPLER_INTERVAL,
            move |outcome, now| {
                if outcome.escalated || outcome.recovered {
                    log_res.info(
                        "resource governor pressure transition",
                        &[
                            field("from", outcome.previous_level.as_str()),
                            field("to", outcome.current_level.as_str()),
                            int_field("rss_bytes", outcome.snapshot.rss_bytes as i64),
                            int_field(
                                "effective_budget_bytes",
                                outcome.snapshot.effective_budget_bytes as i64,
                            ),
                        ],
                    );
                }
                if outcome.reclaim_recommended {
                    let freed = st_res.runtime.reclaim_for_pressure(0, now);
                    if freed > 0 {
                        st_res.runtime.governor.budget().record_reclaim_event();
                    }
                }
            },
        )
    };

    // Phase 9 (D28 / T-9.4): periodic background janitor_run loop (every 5s) to release
    // expired leases, transition expired virtual sessions to `pending` (freezing their buffers),
    // and purge expired open/blocked/cancelled tickets with audit.
    let janitor_handle = {
        let st_janitor = state.clone();
        let log_janitor = logger.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(5));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                interval.tick().await;
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_millis() as i64)
                    .unwrap_or(0);
                let st_bg = st_janitor.clone();
                let tick_res = tokio::task::spawn_blocking(move || {
                    let (_, _, escalated, due_disputes) =
                        st_bg.runtime.run_janitor_tick_full(now)?;
                    let escalated_with_ids: Vec<(String, String, Option<String>, Option<String>)> =
                        escalated
                            .into_iter()
                            .map(|(ws_id, tid, creator_sid)| {
                                let event_id =
                                    mcp_studio_server::disputes_api::governance_event_id_for(
                                        &st_bg,
                                        &ws_id,
                                        "ticket.emergency",
                                        Some(&tid),
                                    );
                                (ws_id, tid, creator_sid, event_id)
                            })
                            .collect();
                    Ok::<_, String>((escalated_with_ids, due_disputes))
                })
                .await;
                match tick_res {
                    Ok(Ok((escalated, due_disputes))) => {
                        for (ws_id, tid, creator_sid, event_id) in escalated {
                            let mut ev_val = serde_json::json!({
                                "workspace_id": ws_id,
                                "ticket_id": tid,
                                "created_by_session_id": creator_sid,
                                "reason": "lead_review_timeout_180s",
                                "escalated_at": now,
                            });
                            let updated_payload = ev_val.to_string();
                            if let Some(ref eid) = event_id
                                && let Some(obj) = ev_val.as_object_mut()
                            {
                                obj.insert("event_id".to_string(), serde_json::json!(eid));
                            }
                            let ev_payload = ev_val.to_string();
                            st_janitor
                                .control
                                .publish_event("ticket.emergency", ev_payload.clone());
                            st_janitor
                                .control
                                .publish_event("ticket.updated", updated_payload);
                            observability::dispatch_webhooks_for_event(
                                &st_janitor,
                                Some(ws_id.as_str()),
                                "ticket.emergency",
                                ev_payload,
                            );
                        }
                        for disp_res in &due_disputes {
                            mcp_studio_server::disputes_api::publish_dispute_outcome_events(
                                &st_janitor,
                                disp_res,
                                "janitor",
                            );
                        }
                    }
                    Ok(Err(e)) => {
                        log_janitor.warn("background janitor tick failed", &[field("error", &e)]);
                    }
                    Err(e) => {
                        log_janitor.warn(
                            "background janitor task join failed",
                            &[field("error", &e.to_string())],
                        );
                    }
                }
            }
        })
    };
    // Start all workspaces marked auto_start independently (no built-in default MCP listener).
    state
        .control
        .supervisor
        .start_auto_workspaces(&state, started_at)
        .await;
    state
        .control
        .proxy_hub
        .start_auto_proxies(&state, started_at)
        .await;
    commands_api::start_auto_commands(&state).await;

    let active = state.control.supervisor.list_active().len() as i64;
    let control_app: Router = control::router(state.clone());

    let control_addr = match config::bind_address(&cfg.control_plane_host, cfg.control_plane_port) {
        Ok(a) => a,
        Err(e) => {
            logger.error("invalid control plane bind address", &[field("error", &e)]);
            std::process::exit(2);
        }
    };
    let control_listener = match TcpListener::bind(control_addr).await {
        Ok(l) => l,
        Err(e) => {
            logger.error(
                "control plane failed to bind",
                &[
                    field("error", &e.to_string()),
                    field("addr", &control_addr.to_string()),
                ],
            );
            std::process::exit(2);
        }
    };

    let tls_acceptor = if cfg.control_plane_tls_mode == config::TlsMode::File {
        let (Some(cert_file), Some(key_file)) = (
            cfg.control_plane_tls_cert_file.as_deref(),
            cfg.control_plane_tls_key_file.as_deref(),
        ) else {
            logger.error(
                "control_plane.tls.mode is 'file' but cert_file or key_file is missing",
                &[],
            );
            std::process::exit(2);
        };
        match tls::load_tls_acceptor(cert_file, key_file) {
            Ok(acc) => Some(acc),
            Err(e) => {
                logger.error(
                    "failed to load control plane TLS config",
                    &[field("error", &e)],
                );
                std::process::exit(2);
            }
        }
    } else {
        None
    };

    logger.info(
        "mcp-studio running",
        &[
            field("version", VERSION),
            field(
                "control_plane",
                &control_listener
                    .local_addr()
                    .map(|a| a.to_string())
                    .unwrap_or_default(),
            ),
            field("tls_mode", cfg.control_plane_tls_mode.label()),
            int_field("active_workspaces", active),
            field("data_dir", &data_dir.to_string_lossy()),
        ],
    );

    let shutdown_notify = Arc::new(tokio::sync::Notify::new());
    let signal_task =
        spawn_shutdown_watcher(state.clone(), shutdown_notify.clone(), logger.clone());

    let server_shutdown = shutdown_notify.clone();
    let serve_logger = logger.clone();
    let mut serve_handle = tokio::spawn(async move {
        if let Some(acceptor) = tls_acceptor {
            tls::serve_tls_with_shutdown(
                control_listener,
                acceptor,
                control_app,
                serve_logger,
                async move {
                    server_shutdown.notified().await;
                },
            )
            .await
        } else {
            axum::serve(
                control_listener,
                control_app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .with_graceful_shutdown(async move {
                server_shutdown.notified().await;
            })
            .await
        }
    });

    let serve_result: std::io::Result<()> = tokio::select! {
        res = &mut serve_handle => {
            match res {
                Ok(inner) => inner,
                Err(join_err) => Err(std::io::Error::other(join_err.to_string())),
            }
        }
        _ = shutdown_notify.notified() => {
            match tokio::time::timeout(std::time::Duration::from_secs(3), &mut serve_handle).await {
                Ok(Ok(inner)) => inner,
                Ok(Err(join_err)) => Err(std::io::Error::other(join_err.to_string())),
                Err(_) => {
                    logger.info(
                        "control plane HTTP drain timed out after 3s; closing remaining sockets",
                        &[],
                    );
                    serve_handle.abort();
                    Ok(())
                }
            }
        }
    };
    let shutdown_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0);
    resource_sampler_handle.abort();
    janitor_handle.abort();
    let canceled_jobs = state.runtime.jobs.cancel_all();
    if canceled_jobs > 0 {
        logger.info(
            "signaled background jobs to stop on shutdown",
            &[int_field("canceled_jobs", canceled_jobs as i64)],
        );
    }
    state.runtime.commands.stop_all().await;
    state.control.supervisor.stop_all(&state, shutdown_ms).await;
    {
        let st_tun = state.clone();
        if let Err(e) = tokio::task::spawn_blocking(move || {
            st_tun.control.tunnels.stop_all(&st_tun, shutdown_ms);
            st_tun.control.proxy_hub.stop_all(&st_tun, shutdown_ms);
        })
        .await
        {
            logger.warn(
                "shutdown tunnel/proxy cleanup join failed",
                &[field("error", &e.to_string())],
            );
        }
    }
    let _drain_report = state
        .control
        .webhooks
        .drain(std::time::Duration::from_secs(2), &logger)
        .await;
    state.control.request_traces.flush();
    signal_task.abort();
    if let Err(e) = serve_result {
        logger.error("control plane stopped", &[field("error", &e.to_string())]);
        logger.flush();
        std::process::exit(2);
    }
    logger.info("mcp-studio stopped cleanly", &[]);
    logger.flush();
}

fn spawn_shutdown_watcher(
    state: http::SharedState,
    shutdown_notify: Arc<tokio::sync::Notify>,
    logger: Arc<Logger>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        wait_for_os_shutdown_signal().await;
        logger.info(
            "shutdown signal received; closing live SSE streams and stopping",
            &[],
        );
        state.control.close_live_subscribers();
        shutdown_notify.notify_waiters();

        // Second Ctrl+C / SIGTERM immediately forces exit if any external resource hangs.
        wait_for_os_shutdown_signal().await;
        eprintln!("mcp-studio: second interrupt received, forcing immediate exit");
        std::process::exit(130);
    })
}

async fn wait_for_os_shutdown_signal() {
    #[cfg(unix)]
    {
        let ctrl_c = async {
            if let Err(e) = tokio::signal::ctrl_c().await {
                eprintln!("mcp-studio: ctrl_c signal listener failed: {e}");
                std::future::pending::<()>().await;
            }
        };
        let terminate = async {
            match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
                Ok(mut sig) => {
                    if sig.recv().await.is_none() {
                        std::future::pending::<()>().await;
                    }
                }
                Err(e) => {
                    eprintln!("mcp-studio: SIGTERM signal listener failed: {e}");
                    std::future::pending::<()>().await;
                }
            }
        };
        tokio::select! {
            _ = ctrl_c => {}
            _ = terminate => {}
        }
    }
    #[cfg(not(unix))]
    {
        if let Err(e) = tokio::signal::ctrl_c().await {
            eprintln!("mcp-studio: ctrl_c signal listener failed: {e}");
            std::future::pending::<()>().await;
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
            eprintln!("Enter a new password (minimum 12 characters) then press Enter:");
            let mut line = String::new();
            if let Err(e) = std::io::stdin().read_line(&mut line) {
                logger.error(
                    "failed to read password from stdin",
                    &[field("error", &e.to_string())],
                );
                std::process::exit(2);
            }
            line.trim_end_matches(['\r', '\n']).to_string()
        }
    };

    if !mcp_studio_storage::accounts::valid_password(&password) {
        logger.error(
            "password does not meet security requirements (min 12 characters, not a common password)",
            &[],
        );
        std::process::exit(2);
    }

    let hash = match mcp_studio_storage::accounts::hash_password(&password) {
        Ok(h) => h,
        Err(e) => {
            logger.error("password hash failed", &[field("error", &e.to_string())]);
            std::process::exit(2);
        }
    };

    match mcp_studio_storage::accounts::reset_password_cli(database.conn(), username, &hash, now) {
        Ok(revoked) => {
            logger.info(
                "account password reset via CLI",
                &[
                    field("username", username),
                    int_field("sessions_revoked", revoked as i64),
                ],
            );
        }
        Err(e) => {
            logger.error("password reset failed", &[field("error", &e.to_string())]);
            std::process::exit(2);
        }
    }
}

fn run_reset_mfa(database: &db::Db, username: &str, now: i64, logger: &Logger) {
    match mcp_studio_storage::accounts::reset_mfa_cli(database.conn(), username, now) {
        Ok(revoked) => {
            logger.info(
                "account MFA reset via CLI",
                &[
                    field("username", username),
                    int_field("sessions_revoked", revoked as i64),
                ],
            );
        }
        Err(e) => {
            logger.error("MFA reset failed", &[field("error", &e.to_string())]);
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
                "failed to read the old master key",
                &[field("error", &e.to_string())],
            );
            std::process::exit(2);
        }
    };
    if current.source == secrets::KeySource::Env {
        logger.error(
            "automatic master key rotation is only supported for file-based keys (<data_dir>/master.key)",
            &[],
        );
        std::process::exit(2);
    }

    let old_version = match secrets::current_key_version(database.conn()) {
        Ok(v) => v,
        Err(e) => {
            logger.error(
                "failed to read key_version",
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
                "secret re-encryption failed (rollback)",
                &[field("error", &e.to_string())],
            );
            std::process::exit(2);
        }
    };

    if let Err(e) = secrets::write_master_key_file(data_dir, &new_key) {
        logger.error(
            "failed to write the new master key file",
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
            "failed to write the rotation audit entry",
            &[field("error", &e.to_string())],
        );
    }

    logger.info(
        "master key rotated successfully",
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
    let old_version = match secrets::current_key_version(database.conn()) {
        Ok(v) => v,
        Err(e) => {
            logger.error(
                "failed to read key_version",
                &[field("error", &e.to_string())],
            );
            std::process::exit(2);
        }
    };
    let new_version = old_version.saturating_add(1);

    let cleared = match secrets::reset_all_secrets(database.conn(), new_version, now) {
        Ok(n) => n,
        Err(e) => {
            logger.error("reset secrets failed", &[field("error", &e.to_string())]);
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
                "failed to write the new master key",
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
            "audit reset secrets failed to write",
            &[field("error", &e.to_string())],
        );
    }

    logger.info(
        "all secrets reset and master key updated",
        &[
            int_field("key_version", i64::from(new_version)),
            int_field("secrets_cleared", cleared as i64),
        ],
    );
}

fn run_backup_cli(
    database: &db::Db,
    bundle_dir: &std::path::Path,
    non_secret_config: serde_json::Value,
    now: i64,
    logger: &Logger,
) {
    match db::create_backup_bundle(database, bundle_dir, non_secret_config, now) {
        Ok(rep) => {
            if let Err(e) = mcp_studio_storage::accounts::insert_audit(
                database.conn(),
                "cli",
                None,
                "system.backup.create",
                Some("system"),
                None,
                None,
                &format!(
                    r#"{{"schema_version":{},"key_version":{},"snapshot_bytes":{}}}"#,
                    rep.manifest.schema_version,
                    rep.manifest.key_version,
                    rep.manifest.snapshot_bytes
                ),
                now,
            ) {
                logger.warn(
                    "failed to write backup audit entry",
                    &[field("error", &e.to_string())],
                );
            }
            logger.info(
                "backup bundle created",
                &[
                    field("bundle_dir", &rep.bundle_dir.to_string_lossy()),
                    field("schema_epoch", &rep.manifest.schema_epoch),
                    int_field("schema_version", i64::from(rep.manifest.schema_version)),
                    int_field("key_version", i64::from(rep.manifest.key_version)),
                    int_field("snapshot_bytes", rep.manifest.snapshot_bytes as i64),
                ],
            );
        }
        Err(e) => {
            logger.error("backup failed", &[field("error", &e.to_string())]);
            std::process::exit(2);
        }
    }
}

fn run_restore_cli(
    database: &mut db::Db,
    bundle_dir: &std::path::Path,
    data_dir: &std::path::Path,
    backups_dir: &std::path::Path,
    env: &EnvLookup,
    now: i64,
    logger: &Logger,
) {
    let master_key = match secrets::resolve_master_key(data_dir, env.get("MCP_STUDIO_MASTER_KEY")) {
        Ok(k) => k,
        Err(e) => {
            logger.error(
                "failed to resolve master key for restore verification",
                &[field("error", &e.to_string())],
            );
            std::process::exit(2);
        }
    };
    let expected_kv = match secrets::current_key_version(database.conn()) {
        Ok(v) => Some(v),
        Err(e) => {
            logger.error(
                "failed to read current key_version before restore",
                &[field("error", &e.to_string())],
            );
            std::process::exit(2);
        }
    };
    match db::restore_backup_bundle(
        database,
        bundle_dir,
        expected_kv,
        Some(&master_key.key),
        Some(backups_dir),
        now,
    ) {
        Ok(rep) => {
            if let Err(e) = mcp_studio_storage::accounts::insert_audit(
                database.conn(),
                "cli",
                None,
                "system.backup.restore",
                Some("system"),
                None,
                None,
                &format!(
                    r#"{{"schema_version":{},"key_version":{},"verified_secrets":{}}}"#,
                    rep.manifest.schema_version, rep.manifest.key_version, rep.verified_secrets
                ),
                now,
            ) {
                logger.warn(
                    "failed to write restore audit entry",
                    &[field("error", &e.to_string())],
                );
            }
            logger.info(
                "backup bundle restored",
                &[
                    field("bundle_dir", &bundle_dir.to_string_lossy()),
                    int_field("schema_version", i64::from(rep.manifest.schema_version)),
                    int_field("key_version", i64::from(rep.manifest.key_version)),
                    int_field("verified_secrets", rep.verified_secrets as i64),
                    field(
                        "pre_restore_backup",
                        rep.pre_restore_backup.as_deref().unwrap_or(""),
                    ),
                ],
            );
        }
        Err(e) => {
            logger.error("restore failed", &[field("error", &e.to_string())]);
            std::process::exit(2);
        }
    }
}

fn run_workspace_sync_export_cli(
    database: &db::Db,
    slug: &str,
    trusted_dirs: &[std::path::PathBuf],
    now: i64,
    logger: &Logger,
) {
    let ws = match mcp_studio_storage::workspaces::get_by_slug(database.conn(), slug) {
        Ok(Some(ws)) => ws,
        Ok(None) => {
            logger.error("workspace not found", &[field("slug", slug)]);
            std::process::exit(2);
        }
        Err(e) => {
            logger.error(
                "failed to query workspace",
                &[field("slug", slug), field("error", &e.to_string())],
            );
            std::process::exit(2);
        }
    };
    match workspaces_api::export_workspace_config_to_disk(database.conn(), &ws.id, trusted_dirs) {
        Ok((path, _)) => {
            if let Err(e) = mcp_studio_storage::accounts::insert_audit(
                database.conn(),
                "cli",
                None,
                "workspace.config_sync.export",
                Some("workspace"),
                Some(&ws.id),
                None,
                &format!(r#"{{"slug":"{}"}}"#, ws.slug),
                now,
            ) {
                logger.warn(
                    "failed to write config-sync export audit entry",
                    &[field("error", &e.to_string())],
                );
            }
            logger.info(
                "workspace config exported",
                &[
                    field("slug", &ws.slug),
                    field("file_path", &path.to_string_lossy()),
                ],
            );
        }
        Err(e) => {
            logger.error(
                "workspace config export failed",
                &[field("slug", &ws.slug), field("error", e.message())],
            );
            std::process::exit(2);
        }
    }
}

fn run_workspace_sync_apply_cli(
    database: &db::Db,
    slug: &str,
    trusted_dirs: &[std::path::PathBuf],
    now: i64,
    logger: &Logger,
) {
    let ws = match mcp_studio_storage::workspaces::get_by_slug(database.conn(), slug) {
        Ok(Some(ws)) => ws,
        Ok(None) => {
            logger.error("workspace not found", &[field("slug", slug)]);
            std::process::exit(2);
        }
        Err(e) => {
            logger.error(
                "failed to query workspace",
                &[field("slug", slug), field("error", &e.to_string())],
            );
            std::process::exit(2);
        }
    };
    match workspaces_api::apply_workspace_config_from_disk(
        database.conn(),
        &ws.id,
        trusted_dirs,
        now,
    ) {
        Ok((path, changes, _)) => {
            if let Err(e) = mcp_studio_storage::accounts::insert_audit(
                database.conn(),
                "cli",
                None,
                "workspace.config_sync.apply",
                Some("workspace"),
                Some(&ws.id),
                None,
                &format!(
                    r#"{{"slug":"{}","changed_fields":{}}}"#,
                    ws.slug,
                    changes.len()
                ),
                now,
            ) {
                logger.warn(
                    "failed to write config-sync apply audit entry",
                    &[field("error", &e.to_string())],
                );
            }
            logger.info(
                "workspace config applied",
                &[
                    field("slug", &ws.slug),
                    field("file_path", &path.to_string_lossy()),
                    int_field("changed_fields", changes.len() as i64),
                ],
            );
        }
        Err(e) => {
            logger.error(
                "workspace config apply failed",
                &[field("slug", &ws.slug), field("error", e.message())],
            );
            std::process::exit(2);
        }
    }
}

fn resolve_replication_source_id(
    machine_id: Option<&str>,
    hostname_env: Result<String, std::env::VarError>,
) -> (String, Option<&'static str>) {
    if let Some(id) = machine_id.map(str::trim).filter(|s| !s.is_empty()) {
        return (id.to_string(), None);
    }
    match hostname_env {
        Ok(raw) => {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                (trimmed.to_string(), None)
            } else {
                ("mcp-studio-local".to_string(), None)
            }
        }
        Err(std::env::VarError::NotPresent) => ("mcp-studio-local".to_string(), None),
        Err(std::env::VarError::NotUnicode(_)) => (
            "mcp-studio-local".to_string(),
            Some("HOSTNAME env var is not valid UTF-8; falling back to default source_id"),
        ),
    }
}

fn run_replication_export_cli(
    database: &db::Db,
    out_path: &std::path::Path,
    sync_key: Option<&str>,
    machine_id: Option<&str>,
    since_ts: i64,
    now: i64,
    logger: &Logger,
) {
    let Some(key) = sync_key.filter(|k| !k.is_empty()) else {
        logger.error(
            "replication sync key is required (--replication-key or MCP_STUDIO_REPLICATION_KEY)",
            &[],
        );
        std::process::exit(2);
    };
    let (source_id, source_warn) =
        resolve_replication_source_id(machine_id, std::env::var("HOSTNAME"));
    if let Some(msg) = source_warn {
        logger.warn(msg, &[]);
    }

    match mcp_studio_storage::replication::export_replication(
        database.conn(),
        key,
        &source_id,
        since_ts,
        now,
    ) {
        Ok((envelope, summary)) => {
            let json_bytes = match serde_json::to_vec_pretty(&envelope) {
                Ok(b) => b,
                Err(e) => {
                    logger.error(
                        "failed to serialize replication envelope",
                        &[field("error", &e.to_string())],
                    );
                    std::process::exit(2);
                }
            };
            if let Some(parent) = out_path.parent()
                && !parent.as_os_str().is_empty()
                && let Err(e) = std::fs::create_dir_all(parent)
            {
                logger.error(
                    "failed to create replication output directory",
                    &[field("error", &e.to_string())],
                );
                std::process::exit(2);
            }
            if let Err(e) = std::fs::write(out_path, &json_bytes) {
                logger.error(
                    "failed to write replication bundle file",
                    &[
                        field("file_path", &out_path.to_string_lossy()),
                        field("error", &e.to_string()),
                    ],
                );
                std::process::exit(2);
            }
            if let Err(e) = mcp_studio_storage::accounts::insert_audit(
                database.conn(),
                "cli",
                None,
                "system.replication.export",
                Some("system"),
                Some(&source_id),
                None,
                &format!(
                    r#"{{"workspaces":{},"memories":{},"since_ts":{}}}"#,
                    summary.workspaces_exported, summary.memories_exported, summary.since_ts
                ),
                now,
            ) {
                logger.warn(
                    "failed to write replication export audit entry",
                    &[field("error", &e.to_string())],
                );
            }
            logger.info(
                "replication delta bundle exported",
                &[
                    field("file_path", &out_path.to_string_lossy()),
                    field("source_machine_id", &summary.source_machine_id),
                    int_field("workspaces", summary.workspaces_exported as i64),
                    int_field("templates", summary.templates_exported as i64),
                    int_field("memories", summary.memories_exported as i64),
                ],
            );
        }
        Err(e) => {
            logger.error(
                "replication export failed",
                &[field("error", &e.to_string())],
            );
            std::process::exit(2);
        }
    }
}

fn run_replication_apply_cli(
    database: &db::Db,
    in_path: &std::path::Path,
    sync_key: Option<&str>,
    strategy_str: &str,
    now: i64,
    logger: &Logger,
) {
    let Some(key) = sync_key.filter(|k| !k.is_empty()) else {
        logger.error(
            "replication sync key is required (--replication-key or MCP_STUDIO_REPLICATION_KEY)",
            &[],
        );
        std::process::exit(2);
    };
    let Some(strategy) = mcp_studio_storage::replication::ConflictStrategy::parse(strategy_str)
    else {
        logger.error(
            "invalid replication strategy",
            &[field("strategy", strategy_str)],
        );
        std::process::exit(2);
    };
    let raw = match std::fs::read_to_string(in_path) {
        Ok(s) => s,
        Err(e) => {
            logger.error(
                "failed to read replication bundle file",
                &[
                    field("file_path", &in_path.to_string_lossy()),
                    field("error", &e.to_string()),
                ],
            );
            std::process::exit(2);
        }
    };
    let envelope: mcp_studio_storage::replication::ReplicationEnvelope =
        match serde_json::from_str(&raw) {
            Ok(env) => env,
            Err(e) => {
                logger.error(
                    "invalid replication bundle JSON",
                    &[field("error", &e.to_string())],
                );
                std::process::exit(2);
            }
        };

    match mcp_studio_storage::replication::apply_replication(
        database.conn(),
        &envelope,
        key,
        strategy,
        now,
    ) {
        Ok(rep) => {
            if rep.applied
                && let Err(e) = mcp_studio_storage::accounts::insert_audit(
                    database.conn(),
                    "cli",
                    None,
                    "system.replication.apply",
                    Some("system"),
                    Some(&rep.source_machine_id),
                    None,
                    &format!(
                        r#"{{"strategy":"{}","fast_forward":{},"conflicts":{},"unchanged":{}}}"#,
                        rep.strategy.as_str(),
                        rep.fast_forward,
                        rep.conflicts,
                        rep.unchanged
                    ),
                    now,
                )
            {
                logger.warn(
                    "failed to write replication apply audit entry",
                    &[field("error", &e.to_string())],
                );
            }
            logger.info(
                if rep.applied {
                    "replication delta bundle applied"
                } else {
                    "replication delta bundle previewed"
                },
                &[
                    field("source_machine_id", &rep.source_machine_id),
                    field("strategy", rep.strategy.as_str()),
                    int_field("unchanged", rep.unchanged as i64),
                    int_field("fast_forward", rep.fast_forward as i64),
                    int_field("conflicts", rep.conflicts as i64),
                ],
            );
        }
        Err(mcp_studio_storage::replication::ReplicationError::ConflictAborted(rep)) => {
            logger.error(
                "replication aborted due to conflicts",
                &[
                    field("source_machine_id", &rep.source_machine_id),
                    int_field("conflicts", rep.conflicts as i64),
                ],
            );
            std::process::exit(3);
        }
        Err(e) => {
            logger.error(
                "replication apply failed",
                &[field("error", &e.to_string())],
            );
            std::process::exit(2);
        }
    }
}

fn format_setup_token_block(token: &str, color: bool) -> String {
    let title = "KEY ACCESS (INITIAL SETUP)";
    let token_len = token.chars().count();
    let inner_width = token_len.max(title.chars().count()).max(44) + 4;
    let bar = "─".repeat(inner_width);
    let centered_title = format!("{title:^inner_width$}");
    let padded_token = format!("  {token:<width$}  ", width = inner_width - 4);

    if color {
        format!(
            "\x1b[36m╭{bar}╮\x1b[0m\n\
             \x1b[36m│\x1b[1;33m{centered_title}\x1b[0;36m│\x1b[0m\n\
             \x1b[36m├{bar}┤\x1b[0m\n\
             \x1b[36m│\x1b[1;92m{padded_token}\x1b[0;36m│\x1b[0m\n\
             \x1b[36m╰{bar}╯\x1b[0m"
        )
    } else {
        format!(
            "╭{bar}╮\n\
             │{centered_title}│\n\
             ├{bar}┤\n\
             │{padded_token}│\n\
             ╰{bar}╯"
        )
    }
}

#[cfg(any(target_os = "linux", test))]
fn systemd_quote_arg(arg: &str) -> String {
    if arg.is_empty()
        || arg
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '"' | '\'' | '\\' | '$'))
    {
        let escaped = arg.replace('\\', "\\\\").replace('"', "\\\"");
        format!("\"{escaped}\"")
    } else {
        arg.to_string()
    }
}

#[cfg(any(target_os = "linux", test))]
fn render_systemd_user_unit(
    bin_path: &std::path::Path,
    cfg: &config::Config,
    data_dir: &std::path::Path,
) -> String {
    let mut exec_parts = vec![
        systemd_quote_arg(&bin_path.to_string_lossy()),
        "--host".to_string(),
        systemd_quote_arg(&cfg.control_plane_host),
        "--port".to_string(),
        cfg.control_plane_port.to_string(),
        "--data-dir".to_string(),
        systemd_quote_arg(&data_dir.to_string_lossy()),
        "--log-level".to_string(),
        cfg.log_level.label().to_string(),
    ];
    if cfg.control_plane_tls_mode != config::TlsMode::Off {
        exec_parts.push("--tls-mode".to_string());
        exec_parts.push(cfg.control_plane_tls_mode.label().to_string());
        if let Some(cert) = &cfg.control_plane_tls_cert_file {
            exec_parts.push("--tls-cert".to_string());
            exec_parts.push(systemd_quote_arg(&cert.to_string_lossy()));
        }
        if let Some(key) = &cfg.control_plane_tls_key_file {
            exec_parts.push("--tls-key".to_string());
            exec_parts.push(systemd_quote_arg(&key.to_string_lossy()));
        }
    }
    for dir in &cfg.trusted_dir_projects {
        exec_parts.push("--trusted-dir".to_string());
        exec_parts.push(systemd_quote_arg(&dir.to_string_lossy()));
    }
    let default_rg = mcp_studio_core::resources::GovernorConfig::default();
    if cfg.resource_governor.soft_ram_pct != default_rg.soft_ram_pct {
        exec_parts.push("--soft-ram-pct".to_string());
        exec_parts.push(cfg.resource_governor.soft_ram_pct.to_string());
    }
    if cfg.resource_governor.hard_ram_pct != default_rg.hard_ram_pct {
        exec_parts.push("--hard-ram-pct".to_string());
        exec_parts.push(cfg.resource_governor.hard_ram_pct.to_string());
    }
    if cfg.resource_governor.min_ram_floor_bytes != default_rg.min_ram_floor_bytes {
        exec_parts.push("--min-ram-floor-mb".to_string());
        exec_parts.push((cfg.resource_governor.min_ram_floor_bytes / (1024 * 1024)).to_string());
    }
    if cfg.resource_governor.max_cap_bytes != default_rg.max_cap_bytes {
        exec_parts.push("--max-ram-cap-mb".to_string());
        match cfg.resource_governor.max_cap_bytes {
            Some(bytes) => exec_parts.push((bytes / (1024 * 1024)).to_string()),
            None => exec_parts.push("none".to_string()),
        }
    }
    if cfg.resource_governor.psi_enabled != default_rg.psi_enabled {
        exec_parts.push("--psi-enabled".to_string());
        exec_parts.push(cfg.resource_governor.psi_enabled.to_string());
    }
    if cfg.resource_governor.min_interactive_workers != default_rg.min_interactive_workers {
        exec_parts.push("--min-interactive-workers".to_string());
        exec_parts.push(cfg.resource_governor.min_interactive_workers.to_string());
    }
    let exec_start = exec_parts.join(" ");
    let floor_mb = (cfg.resource_governor.min_ram_floor_bytes / (1024 * 1024)).max(16);
    let memory_high_mb = cfg
        .resource_governor
        .max_cap_bytes
        .map(|b| (b / (1024 * 1024)).max(floor_mb))
        .unwrap_or(256);
    let memory_low_mb = floor_mb.saturating_mul(2).max(64).min(memory_high_mb);
    format!(
        "[Unit]\nDescription=MCP Studio Control Plane & Proxy Hub\nAfter=network-online.target\nWants=network-online.target\n\n[Service]\nType=simple\nExecStart={exec_start}\nRestart=on-failure\nRestartSec=2\nLimitNOFILE=65536\nMemoryLow={memory_low_mb}M\nMemoryHigh={memory_high_mb}M\nEnvironment=MALLOC_ARENA_MAX=2\nEnvironment=MALLOC_TRIM_THRESHOLD_=131072\nNoNewPrivileges=true\nPrivateTmp=true\n\n[Install]\nWantedBy=default.target\n"
    )
}

#[cfg(any(target_os = "linux", test))]
fn resolve_home_dir(env: &EnvLookup) -> PathBuf {
    match env.get("HOME").filter(|s| !s.trim().is_empty()) {
        Some(h) => PathBuf::from(h),
        None => {
            eprintln!("mcp-studio: HOME environment variable is not set");
            std::process::exit(2);
        }
    }
}

fn run_install_service(cfg: &config::Config, env: &EnvLookup) {
    #[cfg(not(target_os = "linux"))]
    {
        let _unused_args = (cfg, env);
        eprintln!("mcp-studio: --install-service is only supported on Linux (systemd --user)");
        std::process::exit(2);
    }

    #[cfg(target_os = "linux")]
    {
        let home = resolve_home_dir(env);
        let bin_dir = home.join(".local/bin");
        let installed_bin = bin_dir.join("mcp-studio");
        let unit_dir = home.join(".config/systemd/user");
        let unit_file = unit_dir.join("mcp-studio.service");
        let data_dir = cfg.resolve_data_dir(env);

        let current_exe = match std::env::current_exe() {
            Ok(p) => p,
            Err(e) => {
                eprintln!("mcp-studio: failed to locate current executable: {e}");
                std::process::exit(2);
            }
        };

        if let Err(e) = std::fs::create_dir_all(&bin_dir) {
            eprintln!("mcp-studio: failed to create {}: {e}", bin_dir.display());
            std::process::exit(2);
        }
        if let Err(e) = std::fs::create_dir_all(&unit_dir) {
            eprintln!("mcp-studio: failed to create {}: {e}", unit_dir.display());
            std::process::exit(2);
        }
        if let Err(e) = std::fs::create_dir_all(&data_dir) {
            eprintln!("mcp-studio: failed to create {}: {e}", data_dir.display());
            std::process::exit(2);
        }

        let same_exe = match (
            std::fs::canonicalize(&current_exe),
            std::fs::canonicalize(&installed_bin),
        ) {
            (Ok(a), Ok(b)) => a == b,
            _ => current_exe == installed_bin,
        };
        if !same_exe {
            // Copy to a temporary sibling and atomically rename so an active systemd process is replaced cleanly.
            let staged = bin_dir.join(format!(".mcp-studio.new.{}", std::process::id()));
            if let Err(e) = std::fs::copy(&current_exe, &staged) {
                eprintln!(
                    "mcp-studio: failed to copy {} to {}: {e}",
                    current_exe.display(),
                    staged.display()
                );
                std::process::exit(2);
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if let Err(e) =
                    std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o755))
                {
                    mcp_studio_core::remove_temp_file(&staged);
                    eprintln!("mcp-studio: failed to set executable permissions: {e}");
                    std::process::exit(2);
                }
            }
            if let Err(e) = std::fs::rename(&staged, &installed_bin) {
                mcp_studio_core::remove_temp_file(&staged);
                eprintln!(
                    "mcp-studio: failed to install binary to {}: {e}",
                    installed_bin.display()
                );
                std::process::exit(2);
            }
        }

        let unit_body = render_systemd_user_unit(&installed_bin, cfg, &data_dir);
        if let Err(e) = std::fs::write(&unit_file, unit_body) {
            eprintln!("mcp-studio: failed to write {}: {e}", unit_file.display());
            std::process::exit(2);
        }

        for args in [
            vec!["--user", "daemon-reload"],
            vec!["--user", "enable", "mcp-studio.service"],
            vec!["--user", "restart", "mcp-studio.service"],
        ] {
            let status = std::process::Command::new("systemctl").args(&args).status();
            match status {
                Ok(s) if s.success() => {}
                Ok(s) => {
                    eprintln!(
                        "mcp-studio: systemctl {} exited with status {s}",
                        args.join(" ")
                    );
                    std::process::exit(2);
                }
                Err(e) => {
                    eprintln!("mcp-studio: failed to execute systemctl: {e}");
                    std::process::exit(2);
                }
            }
        }

        println!(
            "Installed binary: {}
Installed unit:   {}
Data directory:   {}
Listening on:     http://{}:{}",
            installed_bin.display(),
            unit_file.display(),
            data_dir.display(),
            cfg.control_plane_host,
            cfg.control_plane_port,
        );
    }
}

fn run_uninstall_service(env: &EnvLookup) {
    #[cfg(not(target_os = "linux"))]
    {
        let _unused_env = env;
        eprintln!("mcp-studio: --uninstall-service is only supported on Linux (systemd --user)");
        std::process::exit(2);
    }

    #[cfg(target_os = "linux")]
    {
        let home = resolve_home_dir(env);
        let unit_file = home.join(".config/systemd/user/mcp-studio.service");
        if let Err(e) = std::process::Command::new("systemctl")
            .args(["--user", "disable", "--now", "mcp-studio.service"])
            .status()
        {
            eprintln!("mcp-studio: warning: failed to run systemctl disable: {e}");
        }
        if unit_file.exists()
            && let Err(e) = std::fs::remove_file(&unit_file)
        {
            eprintln!("mcp-studio: failed to remove {}: {e}", unit_file.display());
            std::process::exit(2);
        }
        if let Err(e) = std::process::Command::new("systemctl")
            .args(["--user", "daemon-reload"])
            .status()
        {
            eprintln!("mcp-studio: warning: failed to run systemctl daemon-reload: {e}");
        }
        println!("Removed systemd user service: {}", unit_file.display());
    }
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::{
        format_setup_token_block, render_systemd_user_unit, resolve_replication_source_id,
        systemd_quote_arg,
    };

    #[test]
    fn systemd_unit_renders_exec_start_and_trusted_dirs() {
        let cfg = mcp_studio_server::config::Config {
            control_plane_host: "127.0.0.1".into(),
            control_plane_port: 8787,
            trusted_dir_projects: vec![
                std::path::PathBuf::from("/home/user/projects"),
                std::path::PathBuf::from("/home/user/my projects"),
            ],
            ..Default::default()
        };
        let unit = render_systemd_user_unit(
            std::path::Path::new("/home/user/.local/bin/mcp-studio"),
            &cfg,
            std::path::Path::new("/home/user/.local/share/mcp-studio"),
        );
        assert!(unit.contains("[Service]"));
        assert!(unit.contains(
            "ExecStart=/home/user/.local/bin/mcp-studio --host 127.0.0.1 --port 8787 --data-dir /home/user/.local/share/mcp-studio --log-level info --trusted-dir /home/user/projects --trusted-dir \"/home/user/my projects\""
        ));
        assert!(unit.contains("MemoryLow=64M"));
        assert!(unit.contains("MemoryHigh=256M"));
        assert!(unit.contains("Environment=MALLOC_ARENA_MAX=2"));
        assert!(unit.contains("Environment=MALLOC_TRIM_THRESHOLD_=131072"));
        assert!(unit.contains("WantedBy=default.target"));
        assert_eq!(systemd_quote_arg("plain"), "plain");
        assert_eq!(systemd_quote_arg("with space"), "\"with space\"");
    }

    #[test]
    fn setup_token_block_renders_aligned_box_and_token() {
        let token = "964935aed95642a52539da103832027ca211ada9ff2c39872692845a8bf91cd8";
        let rendered = format_setup_token_block(token, false);
        let lines: Vec<&str> = rendered.lines().collect();
        assert_eq!(lines.len(), 5);

        let expected_width = lines[0].chars().count();
        assert_eq!(expected_width, 70);
        for line in &lines {
            assert_eq!(line.chars().count(), expected_width);
        }
        assert!(lines[0].starts_with('╭') && lines[0].ends_with('╮'));
        assert!(lines[1].contains("KEY ACCESS (INITIAL SETUP)"));
        assert!(lines[2].starts_with('├') && lines[2].ends_with('┤'));
        assert_eq!(lines[3], format!("│  {token}  │"));
        assert!(lines[4].starts_with('╰') && lines[4].ends_with('╯'));
    }

    #[test]
    fn setup_token_block_color_mode_includes_ansi_sequences() {
        let token = "abcd1234";
        let rendered = format_setup_token_block(token, true);
        assert!(rendered.contains("\x1b[36m"));
        assert!(rendered.contains("\x1b[1;92m"));
        assert!(rendered.contains(token));
    }

    #[test]
    fn resolve_replication_source_id_handles_precedence_trim_and_var_errors() {
        assert_eq!(
            resolve_replication_source_id(Some("  node-a  "), Ok("host-b".to_string())),
            ("node-a".to_string(), None)
        );
        assert_eq!(
            resolve_replication_source_id(Some("   "), Ok("  host-b  ".to_string())),
            ("host-b".to_string(), None)
        );
        assert_eq!(
            resolve_replication_source_id(None, Ok("   ".to_string())),
            ("mcp-studio-local".to_string(), None)
        );
        assert_eq!(
            resolve_replication_source_id(None, Err(std::env::VarError::NotPresent)),
            ("mcp-studio-local".to_string(), None)
        );
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            let non_utf8 = std::ffi::OsString::from_vec(vec![0xff, 0xfe]);
            let (id, warn) =
                resolve_replication_source_id(None, Err(std::env::VarError::NotUnicode(non_utf8)));
            assert_eq!(id, "mcp-studio-local");
            assert!(warn.is_some());
        }
    }
}
