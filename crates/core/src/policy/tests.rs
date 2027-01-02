use super::*;

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "mcp-studio-policy-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn trusted_dir_and_symlink_project_root() {
    let base = temp_dir("trusted");
    let trusted = base.join("trusted");
    let project = trusted.join("app");
    let outside = base.join("outside");
    std::fs::create_dir_all(&project).unwrap();
    std::fs::create_dir_all(&outside).unwrap();

    // empty trusted_dirs → deny by default
    assert_eq!(
        validate_project_dir(&project, &[]).unwrap_err(),
        PathPolicyError::UntrustedProjectDir
    );

    // inside trusted → allowed
    let canon = validate_project_dir(&project, std::slice::from_ref(&trusted)).unwrap();
    assert_eq!(canon, std::fs::canonicalize(&project).unwrap());

    // outside trusted → rejected
    assert_eq!(
        validate_project_dir(&outside, std::slice::from_ref(&trusted)).unwrap_err(),
        PathPolicyError::UntrustedProjectDir
    );

    // symlink inside trusted pointing outside → rejected
    #[cfg(unix)]
    {
        let link = trusted.join("sneaky");
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        assert_eq!(
            validate_project_dir(&link, std::slice::from_ref(&trusted)).unwrap_err(),
            PathPolicyError::UntrustedProjectDir
        );
    }

    std::fs::remove_dir_all(&base).ok();
}

#[test]
fn resolve_safe_path_rejects_traversal_symlink_ignored_and_untrusted() {
    let base = temp_dir("safe-path");
    let trusted = base.join("trusted");
    let project = trusted.join("proj");
    let outside = base.join("outside");
    std::fs::create_dir_all(project.join("src")).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(
        project.join("src/main.rs"),
        "fn main() {}
",
    )
    .unwrap();
    std::fs::write(outside.join("secret.txt"), "top-secret").unwrap();

    let ignored = vec![
        ".git".into(),
        ".env".into(),
        "*.key".into(),
        "secrets/".into(),
    ];

    // legitimate read
    let ok = resolve_safe_path(
        &project,
        "src/main.rs",
        &ignored,
        false,
        std::slice::from_ref(&trusted),
    )
    .unwrap();
    assert!(ok.ends_with("src/main.rs"));

    // new file inside src/ for mutation in trusted dir → allowed
    let new_file = resolve_safe_path(
        &project,
        "src/new_mod.rs",
        &ignored,
        true,
        std::slice::from_ref(&trusted),
    )
    .unwrap();
    assert!(new_file.ends_with("src/new_mod.rs"));

    // mutation when trusted_dirs is empty → rejected
    assert_eq!(
        resolve_safe_path(&project, "src/main.rs", &ignored, true, &[]).unwrap_err(),
        PathPolicyError::UntrustedProjectDir
    );

    // path traversal & absolute path → rejected
    assert_eq!(
        resolve_safe_path(&project, "../outside/secret.txt", &ignored, false, &[]).unwrap_err(),
        PathPolicyError::PathTraversal
    );
    assert_eq!(
        resolve_safe_path(&project, "/etc/passwd", &ignored, false, &[]).unwrap_err(),
        PathPolicyError::PathTraversal
    );

    // ignored paths → rejected
    assert_eq!(
        resolve_safe_path(&project, ".env", &ignored, false, &[]).unwrap_err(),
        PathPolicyError::IgnoredPath
    );
    assert_eq!(
        resolve_safe_path(&project, "sub/.env", &ignored, false, &[]).unwrap_err(),
        PathPolicyError::IgnoredPath
    );
    assert_eq!(
        resolve_safe_path(&project, "certs/tls.key", &ignored, false, &[]).unwrap_err(),
        PathPolicyError::IgnoredPath
    );
    assert_eq!(
        resolve_safe_path(&project, "secrets/api.txt", &ignored, false, &[]).unwrap_err(),
        PathPolicyError::IgnoredPath
    );

    // symlink escape outside project root → rejected
    #[cfg(unix)]
    {
        let escape_link = project.join("src/escape.txt");
        std::os::unix::fs::symlink(outside.join("secret.txt"), &escape_link).unwrap();
        assert_eq!(
            resolve_safe_path(
                &project,
                "src/escape.txt",
                &ignored,
                false,
                std::slice::from_ref(&trusted),
            )
            .unwrap_err(),
            PathPolicyError::SymlinkEscape
        );

        // directory symlink outside root + access to a new file inside it → rejected
        let dir_link = project.join("ext");
        std::os::unix::fs::symlink(&outside, &dir_link).unwrap();
        assert_eq!(
            resolve_safe_path(
                &project,
                "ext/new.txt",
                &ignored,
                true,
                std::slice::from_ref(&trusted),
            )
            .unwrap_err(),
            PathPolicyError::SymlinkEscape
        );
    }

    std::fs::remove_dir_all(&base).ok();
}

#[test]
fn tool_policy_and_cross_workspace_d21() {
    let p = ToolPolicy::with_allowlist(["ticket.list", "ticket.create"]).deny("ticket.create");
    assert!(p.is_allowed("ticket.list"));
    assert!(!p.is_allowed("ticket.create")); // denylist wins
    assert!(!p.is_allowed("ticket.freeze")); // outside the allowlist

    // same workspace always allowed
    assert!(allow_cross_workspace(
        "ws-a",
        "ws-a",
        "ticket.create",
        true,
        false
    ));
    // cross-workspace write always rejected even if flag is true
    assert!(!allow_cross_workspace(
        "ws-a",
        "ws-b",
        "code.grep",
        true,
        true
    ));
    // cross-workspace read without flag rejected
    assert!(!allow_cross_workspace(
        "ws-a",
        "ws-b",
        "code.grep",
        false,
        false
    ));
    // cross-workspace read with flag & limited tools allowed
    assert!(allow_cross_workspace(
        "ws-a",
        "ws-b",
        "code.grep",
        false,
        true
    ));
    // cross-workspace read with non-read-only tool rejected
    assert!(!allow_cross_workspace(
        "ws-a",
        "ws-b",
        "ticket.list",
        false,
        true
    ));
}

#[test]
fn job_command_policy_default_deny_and_no_path_spoofing() {
    let default_pol = JobCommandPolicy::default();
    assert!(!default_pol.is_allowed("cargo"));
    assert!(!default_pol.is_allowed("sh"));

    let allow = JobCommandPolicy::with_allowlist(["cargo", "/usr/bin/rustc", "sh", "git"]);
    assert!(allow.is_allowed("cargo"));
    assert!(allow.is_allowed("/usr/bin/rustc"));
    // Shells and disk-mutating binaries remain forbidden even if listed
    assert!(!allow.is_allowed("sh"));
    assert!(!allow.is_allowed("/bin/sh"));
    assert!(!allow.is_allowed("git"));
    assert!(is_forbidden_job_program("rm"));
    assert!(is_forbidden_job_program("/usr/bin/sed"));
    assert!(is_forbidden_job_program("powershell.exe"));
    assert!(!is_forbidden_job_program("cargo"));
    // Bare allowlist entry must not allow path-spoofed binaries
    assert!(!allow.is_allowed("./cargo"));
    assert!(!allow.is_allowed("/tmp/cargo"));
    // Malformed input rejected
    assert!(!allow.is_allowed("cargo test"));
    assert!(!allow.is_allowed("cargo\n"));
    assert!(!allow.is_allowed("../cargo"));
}

#[test]
fn policy_dsl_deny_overrides_and_first_match() {
    let raw_deny_overrides = r#"{
            "mode": "deny_overrides",
            "default_effect": "allow",
            "rules": [
                {
                    "id": "allow-virtual",
                    "effect": "allow",
                    "when": { "tool": "virtual.*" }
                },
                {
                    "id": "deny-env-main",
                    "effect": "deny",
                    "when": {
                        "tool": "virtual.*",
                        "path": "*.env*",
                        "branch": "main"
                    }
                }
            ]
        }"#;
    let set = parse_policy_dsl(raw_deny_overrides).unwrap();
    let dec_denied = set.evaluate(&PolicyContext {
        agent_id: Some("agent-1"),
        session_source: Some("body_uuid"),
        tool: "virtual.edit",
        path: Some("config/.env.prod"),
        branch: Some("main"),
        now_ms: 0,
    });
    assert!(!dec_denied.allowed);
    assert_eq!(dec_denied.matched_rule_id.as_deref(), Some("deny-env-main"));

    let dec_allowed = set.evaluate(&PolicyContext {
        agent_id: Some("agent-1"),
        session_source: Some("body_uuid"),
        tool: "virtual.edit",
        path: Some("src/main.rs"),
        branch: Some("main"),
        now_ms: 0,
    });
    assert!(dec_allowed.allowed);
    assert_eq!(
        dec_allowed.matched_rule_id.as_deref(),
        Some("allow-virtual")
    );

    // Same rules under first_match: allow-virtual matches first and wins.
    let mut first_match = set.clone();
    first_match.mode = PolicyEvalMode::FirstMatch;
    let dec_first = first_match.evaluate(&PolicyContext {
        agent_id: Some("agent-1"),
        session_source: Some("body_uuid"),
        tool: "virtual.edit",
        path: Some("config/.env.prod"),
        branch: Some("main"),
        now_ms: 0,
    });
    assert!(dec_first.allowed);
    assert_eq!(dec_first.matched_rule_id.as_deref(), Some("allow-virtual"));
}

#[test]
fn policy_dsl_utc_window_and_session_source_conditions() {
    let raw = r#"{
            "mode": "deny_overrides",
            "default_effect": "allow",
            "rules": [
                {
                    "id": "deny-night-deploys",
                    "effect": "deny",
                    "when": {
                        "session_source": "body_uuid",
                        "tool": "job.start",
                        "utc_window": { "start": "22:00", "end": "06:00" }
                    }
                }
            ]
        }"#;
    let set = parse_policy_dsl(raw).unwrap();
    // 23:30 UTC -> inside wrap-around window -> denied
    let at_2330 = (23 * 3600 + 30 * 60) * 1000;
    let d1 = set.evaluate(&PolicyContext {
        agent_id: Some("a1"),
        session_source: Some("body_uuid"),
        tool: "job.start",
        path: None,
        branch: None,
        now_ms: at_2330,
    });
    assert!(!d1.allowed);
    // 12:00 UTC -> outside window -> allowed
    let at_1200 = (12 * 3600) * 1000;
    let d2 = set.evaluate(&PolicyContext {
        agent_id: Some("a1"),
        session_source: Some("body_uuid"),
        tool: "job.start",
        path: None,
        branch: None,
        now_ms: at_1200,
    });
    assert!(d2.allowed);
}

#[test]
fn policy_dsl_rejects_invalid_rules() {
    // Duplicate rule IDs
    let dup = r#"{"rules":[{"id":"r1","effect":"deny"},{"id":"r1","effect":"allow"}]}"#;
    assert!(matches!(
        parse_policy_dsl(dup),
        Err(PolicyDslError::DuplicateRuleId(_))
    ));

    // Invalid session_source
    let bad_src = r#"{"rules":[{"id":"r1","effect":"deny","when":{"session_source":"cookie"}}]}"#;
    assert!(matches!(
        parse_policy_dsl(bad_src),
        Err(PolicyDslError::InvalidSessionSource { .. })
    ));

    // Invalid UTC window
    let bad_win = r#"{"rules":[{"id":"r1","effect":"deny","when":{"utc_window":{"start":"25:00","end":"06:00"}}}]}"#;
    assert!(matches!(
        parse_policy_dsl(bad_win),
        Err(PolicyDslError::InvalidUtcWindow { .. })
    ));

    // Equal start and end UTC window
    let eq_win = r#"{"rules":[{"id":"r1","effect":"deny","when":{"utc_window":{"start":"10:00","end":"10:00"}}}]}"#;
    assert!(matches!(
        parse_policy_dsl(eq_win),
        Err(PolicyDslError::InvalidUtcWindow { .. })
    ));
}

#[test]
fn quota_tracker_rate_window_daily_tokens_buffer_and_reset() {
    let mut tracker = QuotaTracker::default();
    let cfg = WorkspaceQuotaConfig {
        max_tool_calls_per_minute: 2,
        max_execution_ms_per_hour: 5_000,
        max_buffer_bytes: 1_024,
        max_index_symbols: 100,
        max_daily_tokens: 500,
        cost_per_1k_input_micros: 3_000,
        cost_per_1k_output_micros: 15_000,
    };
    let ok_snap = QuotaUsageSnapshot {
        daily_tokens: 100,
        buffer_bytes: 256,
        index_symbols: 10,
    };

    // 2 calls within 1 minute pass; 3rd is rejected with retry_after_secs
    assert!(
        tracker
            .check_and_record_call("ws-1", &cfg, ok_snap, 10_000)
            .is_ok()
    );
    assert!(
        tracker
            .check_and_record_call("ws-1", &cfg, ok_snap, 20_000)
            .is_ok()
    );
    let err = tracker
        .check_and_record_call("ws-1", &cfg, ok_snap, 30_000)
        .unwrap_err();
    assert_eq!(err.resource, "tool_calls_per_minute");
    assert_eq!(err.retry_after_secs, 40);

    // After 60s window expires, call is allowed again
    assert!(
        tracker
            .check_and_record_call("ws-1", &cfg, ok_snap, 71_000)
            .is_ok()
    );

    // Daily token budget exceeded
    let tok_err = tracker
        .check_and_record_call(
            "ws-2",
            &cfg,
            QuotaUsageSnapshot {
                daily_tokens: 500,
                buffer_bytes: 0,
                index_symbols: 0,
            },
            71_000,
        )
        .unwrap_err();
    assert_eq!(tok_err.resource, "daily_tokens");

    // Buffer bytes exceeded
    let buf_err = tracker
        .check_and_record_call(
            "ws-2",
            &cfg,
            QuotaUsageSnapshot {
                daily_tokens: 0,
                buffer_bytes: 1_024,
                index_symbols: 0,
            },
            71_000,
        )
        .unwrap_err();
    assert_eq!(buf_err.resource, "buffer_bytes");

    // Execution duration per hour exceeded
    tracker.record_execution_ms("ws-3", 5_000, 10_000);
    let exec_err = tracker
        .check_and_record_call("ws-3", &cfg, ok_snap, 20_000)
        .unwrap_err();
    assert_eq!(exec_err.resource, "execution_ms_per_hour");

    // UTC bucket day & cost estimation
    assert_eq!(utc_bucket_day(0), "1970-01-01");
    assert_eq!(utc_bucket_day(1_796_515_200_000), "2026-12-06");
    assert_eq!(estimate_tokens(0), 0);
    assert_eq!(estimate_tokens(1), 1);
    assert_eq!(estimate_tokens(400), 100);
    assert_eq!(estimate_cost_micros(1_000, 1_000, &cfg), 18_000);
}

#[test]
fn detect_project_stack_covers_all_five_stacks_mixed_and_empty() {
    let base = temp_dir("stack-detect");

    // 1. Empty directory
    let empty = base.join("empty");
    std::fs::create_dir_all(&empty).unwrap();
    let d_empty = detect_project_stack(&empty).unwrap();
    assert_eq!(d_empty.primary_language, None);
    assert!(d_empty.languages.is_empty());
    assert!(
        d_empty
            .recommended_ignored_paths
            .contains(&".git".to_string())
    );

    // 2. Rust / Cargo
    let rust_dir = base.join("rust");
    std::fs::create_dir_all(&rust_dir).unwrap();
    std::fs::write(rust_dir.join("Cargo.toml"), "[package]\nname = \"x\"\n").unwrap();
    let d_rust = detect_project_stack(&rust_dir).unwrap();
    assert_eq!(d_rust.primary_language.as_deref(), Some("rust"));
    assert_eq!(d_rust.package_manager.as_deref(), Some("cargo"));
    assert_eq!(d_rust.recommended_template.as_deref(), Some("rust-service"));
    assert!(
        d_rust
            .recommended_ignored_paths
            .contains(&"target".to_string())
    );

    // 3. Node / TypeScript + pnpm
    let ts_dir = base.join("ts");
    std::fs::create_dir_all(&ts_dir).unwrap();
    std::fs::write(ts_dir.join("package.json"), "{}").unwrap();
    std::fs::write(ts_dir.join("tsconfig.json"), "{}").unwrap();
    std::fs::write(ts_dir.join("pnpm-lock.yaml"), "").unwrap();
    let d_ts = detect_project_stack(&ts_dir).unwrap();
    assert_eq!(d_ts.primary_language.as_deref(), Some("typescript"));
    assert_eq!(d_ts.package_manager.as_deref(), Some("pnpm"));
    assert_eq!(d_ts.recommended_template.as_deref(), Some("web-ts"));
    assert!(
        d_ts.recommended_ignored_paths
            .contains(&"node_modules".to_string())
    );

    // 4. Python + uv + ruff
    let py_dir = base.join("py");
    std::fs::create_dir_all(&py_dir).unwrap();
    std::fs::write(py_dir.join("pyproject.toml"), "[project]\nname='a'\n").unwrap();
    std::fs::write(py_dir.join("uv.lock"), "").unwrap();
    std::fs::write(py_dir.join("ruff.toml"), "").unwrap();
    let d_py = detect_project_stack(&py_dir).unwrap();
    assert_eq!(d_py.primary_language.as_deref(), Some("python"));
    assert_eq!(d_py.package_manager.as_deref(), Some("uv"));
    assert_eq!(d_py.recommended_template.as_deref(), Some("python-uv"));
    assert!(d_py.recommended_checks.iter().any(|c| c.contains("ruff")));

    // 5. Go
    let go_dir = base.join("go");
    std::fs::create_dir_all(&go_dir).unwrap();
    std::fs::write(go_dir.join("go.mod"), "module example.com/m\n").unwrap();
    let d_go = detect_project_stack(&go_dir).unwrap();
    assert_eq!(d_go.primary_language.as_deref(), Some("go"));
    assert_eq!(d_go.package_manager.as_deref(), Some("go"));

    // 6. Godot
    let gd_dir = base.join("godot");
    std::fs::create_dir_all(&gd_dir).unwrap();
    std::fs::write(gd_dir.join("project.godot"), "config_version=5\n").unwrap();
    let d_gd = detect_project_stack(&gd_dir).unwrap();
    assert_eq!(d_gd.primary_language.as_deref(), Some("gdscript"));
    assert_eq!(d_gd.recommended_template.as_deref(), Some("godot-game"));
    assert!(
        d_gd.recommended_ignored_paths
            .contains(&".godot".to_string())
    );

    // 7. Mixed Rust + TypeScript
    let mix_dir = base.join("mixed");
    std::fs::create_dir_all(&mix_dir).unwrap();
    std::fs::write(mix_dir.join("Cargo.toml"), "").unwrap();
    std::fs::write(mix_dir.join("package.json"), "{}").unwrap();
    std::fs::write(mix_dir.join("tsconfig.json"), "{}").unwrap();
    let d_mix = detect_project_stack(&mix_dir).unwrap();
    assert_eq!(d_mix.primary_language.as_deref(), Some("rust"));
    assert_eq!(
        d_mix.languages,
        vec!["rust".to_string(), "typescript".to_string()]
    );
    assert!(
        d_mix
            .recommended_ignored_paths
            .contains(&"target".to_string())
    );
    assert!(
        d_mix
            .recommended_ignored_paths
            .contains(&"node_modules".to_string())
    );

    std::fs::remove_dir_all(&base).ok();
}

#[test]
fn fingerprint_tool_args_ignores_session_meta_and_distinguishes_paths() {
    let a = serde_json::json!({
        "path": "src/main.rs",
        "limit": 100,
        "session_id": "sess-1"
    });
    let b = serde_json::json!({
        "limit": 100,
        "session-id": "sess-999",
        "mcp_session_id": "different",
        "path": "src/main.rs"
    });
    let c = serde_json::json!({
        "path": "src/lib.rs",
        "limit": 100,
        "session_id": "sess-1"
    });

    assert_eq!(fingerprint_tool_args(&a), fingerprint_tool_args(&b));
    assert_ne!(fingerprint_tool_args(&a), fingerprint_tool_args(&c));
}

#[test]
fn session_guard_identical_loop_trips_and_allows_distinct_reads() {
    let cfg = SessionGuardConfig {
        max_identical_calls: 4,
        max_consecutive_errors: 5,
        max_calls_per_minute: 120,
        window_ms: 60_000,
        cooldown_ms: 30_000,
        ..SessionGuardConfig::default()
    };
    let mut guard = SessionGuardTracker::new(cfg);

    // 1. Sequential multi-file reads with distinct paths -> zero false positives
    for i in 0..10 {
        let h = fingerprint_tool_args(&serde_json::json!({ "path": format!("src/file_{i}.rs") }));
        assert!(
            guard
                .check_admission("ws-1", "sess-reader", "file.read", h, 1_000 + i * 100)
                .is_ok()
        );
    }
    let reader_status = guard.inspect_session("ws-1", "sess-reader", 2_000);
    assert!(!reader_status.tripped);
    assert_eq!(reader_status.status, "healthy");
    assert_eq!(reader_status.calls_in_last_minute, 10);

    // 2. Repeated identical calls -> 4 allowed, 5th trips with replan_hint
    let same_hash = fingerprint_tool_args(&serde_json::json!({ "path": "src/stuck.rs" }));
    for i in 0..4 {
        assert!(
            guard
                .check_admission(
                    "ws-1",
                    "sess-loop",
                    "file.read",
                    same_hash,
                    10_000 + i * 500
                )
                .is_ok()
        );
    }
    let trip = guard
        .check_admission("ws-1", "sess-loop", "file.read", same_hash, 12_500)
        .unwrap_err();
    assert_eq!(trip.code, "agent_loop_detected");
    assert_eq!(trip.reason, SessionGuardReason::IdenticalLoop);
    assert!(trip.newly_tripped);
    assert_eq!(trip.cooldown_remaining_ms, 30_000);
    assert!(trip.replan_hint.contains("file.read"));

    // Follow-up call during cooldown stays blocked with newly_tripped = false
    let again = guard
        .check_admission("ws-1", "sess-loop", "file.list", 42, 15_000)
        .unwrap_err();
    assert_eq!(again.code, "agent_loop_detected");
    assert!(!again.newly_tripped);
    assert_eq!(again.cooldown_remaining_ms, 27_500);

    let st = guard.inspect_session("ws-1", "sess-loop", 15_000);
    assert!(st.tripped);
    assert_eq!(st.status, "tripped");
    assert_eq!(st.trip_reason, Some(SessionGuardReason::IdenticalLoop));
    assert_eq!(st.trip_count, 1);
}

#[test]
fn session_guard_consecutive_errors_cooldown_recovery_and_manual_reset() {
    let cfg = SessionGuardConfig {
        max_identical_calls: 10,
        max_consecutive_errors: 3,
        max_calls_per_minute: 120,
        window_ms: 60_000,
        cooldown_ms: 20_000,
        ..SessionGuardConfig::default()
    };
    let mut guard = SessionGuardTracker::new(cfg);

    // Two errors then a success resets the consecutive counter
    assert!(
        guard
            .record_outcome("ws-1", "sess-err", "virtual.edit", 1, true, 1_000)
            .is_none()
    );
    assert!(
        guard
            .record_outcome("ws-1", "sess-err", "virtual.edit", 2, true, 2_000)
            .is_none()
    );
    assert!(
        guard
            .record_outcome("ws-1", "sess-err", "virtual.edit", 3, false, 3_000)
            .is_none()
    );
    assert_eq!(
        guard
            .inspect_session("ws-1", "sess-err", 3_000)
            .consecutive_errors,
        0
    );

    // Three consecutive errors trip the breaker
    assert!(
        guard
            .record_outcome("ws-1", "sess-err", "virtual.edit", 4, true, 4_000)
            .is_none()
    );
    assert!(
        guard
            .record_outcome("ws-1", "sess-err", "virtual.edit", 5, true, 5_000)
            .is_none()
    );
    let tripped = guard
        .record_outcome("ws-1", "sess-err", "virtual.edit", 6, true, 6_000)
        .expect("3rd consecutive error must trip breaker");
    assert_eq!(tripped.code, "agent_loop_detected");
    assert_eq!(tripped.reason, SessionGuardReason::ConsecutiveErrors);
    assert!(tripped.newly_tripped);
    assert_eq!(tripped.cooldown_remaining_ms, 20_000);

    // Blocked during cooldown
    assert!(
        guard
            .check_admission("ws-1", "sess-err", "file.read", 99, 10_000)
            .is_err()
    );

    // Auto-recovers after cooldown_ms (6_000 + 20_000 = 26_000)
    assert!(
        guard
            .check_admission("ws-1", "sess-err", "file.read", 99, 26_000)
            .is_ok()
    );
    let recovered = guard.inspect_session("ws-1", "sess-err", 26_000);
    assert!(!recovered.tripped);
    assert_eq!(recovered.status, "healthy");

    // Trip again, then operator manually resets immediately
    assert!(
        guard
            .record_outcome("ws-1", "sess-err", "job.start", 10, true, 27_000)
            .is_none()
    );
    assert!(
        guard
            .record_outcome("ws-1", "sess-err", "job.start", 11, true, 28_000)
            .is_none()
    );
    assert!(
        guard
            .record_outcome("ws-1", "sess-err", "job.start", 12, true, 29_000)
            .is_some()
    );
    assert!(guard.inspect_session("ws-1", "sess-err", 29_500).tripped);

    assert!(guard.reset_session("ws-1", "sess-err"));
    assert!(!guard.inspect_session("ws-1", "sess-err", 29_500).tripped);
    assert!(
        guard
            .check_admission("ws-1", "sess-err", "file.read", 100, 29_600)
            .is_ok()
    );
}

#[test]
fn session_guard_isolation_quota_and_bounded_eviction() {
    let cfg = SessionGuardConfig {
        max_identical_calls: 2,
        max_consecutive_errors: 5,
        max_calls_per_minute: 3,
        window_ms: 60_000,
        cooldown_ms: 30_000,
        max_tracked_sessions: 3,
        ..SessionGuardConfig::default()
    };
    let mut guard = SessionGuardTracker::new(cfg);

    // Trip (ws-1, sess-a) via identical loop
    assert!(
        guard
            .check_admission("ws-1", "sess-a", "code.grep", 7, 1_000)
            .is_ok()
    );
    assert!(
        guard
            .check_admission("ws-1", "sess-a", "code.grep", 7, 2_000)
            .is_ok()
    );
    assert!(
        guard
            .check_admission("ws-1", "sess-a", "code.grep", 7, 3_000)
            .is_err()
    );

    // Different session in same workspace and same session in different workspace stay isolated
    assert!(
        guard
            .check_admission("ws-1", "sess-b", "code.grep", 7, 3_100)
            .is_ok()
    );
    assert!(
        guard
            .check_admission("ws-2", "sess-a", "code.grep", 7, 3_200)
            .is_ok()
    );

    // Per-session calls-per-minute quota enforced on (ws-1, sess-b)
    assert!(
        guard
            .check_admission("ws-1", "sess-b", "file.read", 11, 3_300)
            .is_ok()
    );
    assert!(
        guard
            .check_admission("ws-1", "sess-b", "file.read", 12, 3_400)
            .is_ok()
    );
    let quota_err = guard
        .check_admission("ws-1", "sess-b", "file.read", 13, 3_500)
        .unwrap_err();
    assert_eq!(quota_err.code, "session_tool_quota_exceeded");
    assert_eq!(quota_err.reason, SessionGuardReason::SessionQuotaExceeded);
    assert!(!quota_err.newly_tripped);
    assert!(quota_err.retry_after_ms >= 59_000);

    // Bounded eviction keeps tracked sessions <= max_tracked_sessions (3)
    assert!(
        guard
            .check_admission("ws-3", "sess-c", "file.list", 1, 4_000)
            .is_ok()
    );
    assert!(guard.tracked_session_count() <= 3);
}

#[test]
fn t_debt_1_parse_ignored_paths_json_handles_empty_valid_and_corrupt() {
    assert_eq!(parse_ignored_paths_json("").unwrap(), Vec::<String>::new());
    assert_eq!(
        parse_ignored_paths_json("   \n\t").unwrap(),
        Vec::<String>::new()
    );
    assert_eq!(
        parse_ignored_paths_json(r#"[".env","secrets/"]"#).unwrap(),
        vec![".env".to_string(), "secrets/".to_string()]
    );
    assert!(parse_ignored_paths_json("{not-valid-json").is_err());
    assert!(parse_ignored_paths_json(r#"{"pattern":".env"}"#).is_err());
}

#[test]
fn t44_3_session_guard_exempts_bounded_commit_parity_retries_and_human_review() {
    let mut guard = SessionGuardTracker::new(SessionGuardConfig {
        enabled: true,
        max_identical_calls: 2,
        max_consecutive_errors: 2,
        max_calls_per_minute: 20,
        window_ms: 60_000,
        cooldown_ms: 10_000,
        max_tracked_sessions: 16,
    });

    // Up to 3 guided `commit_parity_rejected` responses per ticket must NOT trip consecutive errors.
    for retry in 1..=DEFAULT_MAX_PARITY_EXEMPT_RETRIES {
        assert!(
            guard
                .check_admission(
                    "ws-1",
                    "sess-p",
                    "buffer.commit",
                    retry,
                    (retry as i64) * 100
                )
                .is_ok()
        );
        let trip = guard.record_outcome_with_code(
            "ws-1",
            "sess-p",
            "buffer.commit",
            retry,
            Some("commit_parity_rejected"),
            Some(retry),
            (retry as i64) * 100 + 10,
        );
        assert!(trip.is_none(), "retry {retry} should remain exempt");
    }

    // `pending_human_review` must NEVER trip consecutive errors or identical-call loop.
    for n in 0..4 {
        assert!(
            guard
                .check_admission("ws-1", "sess-p", "buffer.commit", 999, 1_000 + n * 100)
                .is_ok()
        );
        let trip = guard.record_outcome_with_code(
            "ws-1",
            "sess-p",
            "buffer.commit",
            999,
            Some("pending_human_review"),
            None,
            1_000 + n * 100 + 10,
        );
        assert!(trip.is_none(), "pending_human_review must never trip");
    }

    // Rejections past the 3-retry cap DO count toward `ConsecutiveErrors` and trip breaker.
    assert!(
        guard
            .check_admission("ws-1", "sess-p", "buffer.commit", 40, 2_000)
            .is_ok()
    );
    assert!(
        guard
            .record_outcome_with_code(
                "ws-1",
                "sess-p",
                "buffer.commit",
                40,
                Some("commit_parity_rejected"),
                Some(4),
                2_010,
            )
            .is_none()
    );
    assert!(
        guard
            .check_admission("ws-1", "sess-p", "buffer.commit", 41, 2_100)
            .is_ok()
    );
    let tripped = guard
        .record_outcome_with_code(
            "ws-1",
            "sess-p",
            "buffer.commit",
            41,
            Some("commit_parity_rejected"),
            Some(5),
            2_110,
        )
        .expect("exceeding exempt retries should trip consecutive error breaker");
    assert_eq!(tripped.code, "agent_loop_detected");
    assert_eq!(tripped.reason, SessionGuardReason::ConsecutiveErrors);
}

#[test]
fn t_f46c_3_load_gitignore_patterns_distinguishes_not_found_from_io_error() {
    let dir = temp_dir("gitignore-io");

    // 1. Missing .gitignore is valid and returns empty patterns.
    assert_eq!(load_gitignore_patterns(&dir).unwrap(), Vec::<String>::new());
    assert_eq!(
        effective_read_exclusions(&dir, &["custom/".to_string()], true).unwrap(),
        vec!["custom/".to_string()]
    );

    // 2. Regular .gitignore parses non-comment, non-negated entries and deduplicates.
    let valid_dir = temp_dir("gitignore-valid");
    std::fs::write(
        valid_dir.join(".gitignore"),
        "# comment\n!keep.log\n./dist/\nnode_modules\n\n",
    )
    .unwrap();
    assert_eq!(
        load_gitignore_patterns(&valid_dir).unwrap(),
        vec!["dist".to_string(), "node_modules".to_string()]
    );
    assert_eq!(
        effective_read_exclusions(&valid_dir, &["dist".to_string()], true).unwrap(),
        vec!["dist".to_string(), "node_modules".to_string()]
    );

    // 3. Directory at .gitignore triggers a non-NotFound I/O error (propagated fail-closed).
    let bad_dir = temp_dir("gitignore-is-dir");
    std::fs::create_dir(bad_dir.join(".gitignore")).unwrap();
    let err = load_gitignore_patterns(&bad_dir).unwrap_err();
    assert_ne!(err.kind(), std::io::ErrorKind::NotFound);
    assert!(effective_read_exclusions(&bad_dir, &[], true).is_err());
    assert_eq!(
        effective_read_exclusions(&bad_dir, &["explicit".to_string()], false).unwrap(),
        vec!["explicit".to_string()]
    );

    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&valid_dir);
    let _ = std::fs::remove_dir_all(&bad_dir);
}
