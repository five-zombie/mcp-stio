use super::*;

fn temp_workspace(tag: &str) -> (PathBuf, PathBuf) {
    let base = std::env::temp_dir().join(format!(
        "mcp-studio-ve-t35-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let proj = base.join("proj");
    let journal = base.join("journals");
    std::fs::create_dir_all(proj.join("src")).unwrap();
    std::fs::create_dir_all(&journal).unwrap();
    (base, proj)
}

fn update_target(path: &str) -> Vec<FileTarget> {
    vec![FileTarget {
        path: path.to_string(),
        op: FileOp::Update,
        symbol: None,
    }]
}

#[test]
fn shared_arc_base_trunk_deduplicates_ram_across_concurrent_tickets() {
    let (base, proj) = temp_workspace("arc-dedup");
    let content = "a".repeat(4096);
    std::fs::write(proj.join("src/big.txt"), &content).unwrap();

    let mut mgr = VirtualEditorManager::new(base.join("journals"));
    let targets = update_target("src/big.txt");

    mgr.open_buffer(
        "ws1",
        &proj,
        "t1",
        "agent-a",
        "src/big.txt",
        &targets,
        None,
        1_000,
    )
    .unwrap();
    let ram_one = mgr.workspace_ram_bytes("ws1");
    assert_eq!(
        ram_one, 4096,
        "single unpatched session must share one 4KiB Arc<[u8]> with BufferStore"
    );

    mgr.open_buffer(
        "ws1",
        &proj,
        "t2",
        "agent-b",
        "src/big.txt",
        &targets,
        None,
        2_000,
    )
    .unwrap();
    let ram_two = mgr.workspace_ram_bytes("ws1");
    assert_eq!(
        ram_two, 4096,
        "second ticket opening identical file version must share the exact same Arc<[u8]> without 2x RAM"
    );

    let ws = mgr.workspaces.get("ws1").unwrap();
    let s1 = ws
        .sessions
        .get(&("t1".into(), "src/big.txt".into()))
        .unwrap();
    let s2 = ws
        .sessions
        .get(&("t2".into(), "src/big.txt".into()))
        .unwrap();
    assert!(Arc::ptr_eq(&s1.base_trunk, &s2.base_trunk));

    std::fs::remove_dir_all(&base).ok();
}

#[test]
fn reclaim_evicts_cold_buffers_preserves_pinned_and_reloads_deltas_transparently() {
    let (base, proj) = temp_workspace("reclaim-reload");
    std::fs::write(proj.join("src/a.rs"), "pub fn alpha() -> i32 { 1 }\n").unwrap();
    std::fs::write(
        proj.join("src/b.rs"),
        "pub fn beta() -> i32 { 200 }\npub fn gamma() -> i32 { 300 }\n",
    )
    .unwrap();

    let mut mgr = VirtualEditorManager::new(base.join("journals"));
    let t_a = update_target("src/a.rs");
    let t_b = update_target("src/b.rs");

    mgr.open_buffer("ws1", &proj, "t1", "agent-a", "src/a.rs", &t_a, None, 1_000)
        .unwrap();
    mgr.open_buffer("ws1", &proj, "t2", "agent-b", "src/b.rs", &t_b, None, 2_000)
        .unwrap();

    // Patch both tickets so both have live delta ops in their SSD journals.
    mgr.patch_buffer_snippet(
        "ws1", "t1", None, "src/a.rs", "alpha", "{ 1 }", "{ 111 }", None, 3_000,
    )
    .unwrap();
    mgr.patch_buffer_snippet(
        "ws1", "t2", None, "src/b.rs", "beta", "{ 200 }", "{ 222 }", None, 4_000,
    )
    .unwrap();

    // Pin t1 (simulating QuiesceGate) and trigger Critical reclaim.
    mgr.set_ticket_pinned("ws1", "t1", "src/a.rs", true)
        .unwrap();
    let stats = mgr.reclaim(PressureLevel::Critical, 0, 100_000, true);
    assert!(
        stats.idle_evicted + stats.budget_evicted >= 1,
        "cold non-pinned buffer t2 must be evicted: {stats:?}"
    );

    {
        let ws = mgr.workspaces.get("ws1").unwrap();
        let id1 = session_store_id("t1", "src/a.rs");
        let id2 = session_store_id("t2", "src/b.rs");
        assert!(
            ws.store.is_materialized(&id1, "src/a.rs"),
            "pinned buffer t1 must remain materialized"
        );
        assert!(
            !ws.store.is_materialized(&id2, "src/b.rs"),
            "unpinned cold buffer t2 must be evicted to SSD journal"
        );
    }

    // Accessing evicted t2 transparently reloads from base_trunk + journal with delta intact!
    let preview = mgr.preview_buffer("ws1", "t2", None, "src/b.rs").unwrap();
    assert_eq!(
        preview,
        "pub fn beta() -> i32 { 222 }\npub fn gamma() -> i32 { 300 }\n"
    );

    // Follow-up non-overlapping patch & commit on the reloaded buffer must preserve both deltas.
    mgr.patch_buffer_snippet(
        "ws1", "t2", None, "src/b.rs", "gamma", "{ 300 }", "{ 333 }", None, 101_000,
    )
    .unwrap();
    let committed = mgr
        .commit_ticket("ws1", &proj, "t2", &t_b, CommitOptions::default(), 102_000)
        .unwrap();
    assert_eq!(committed.len(), 1);
    assert_eq!(
        std::fs::read_to_string(proj.join("src/b.rs")).unwrap(),
        "pub fn beta() -> i32 { 222 }\npub fn gamma() -> i32 { 333 }\n"
    );

    std::fs::remove_dir_all(&base).ok();
}

#[test]
fn orphan_committed_log_pruned_when_last_session_for_path_finishes() {
    let (base, proj) = temp_workspace("prune-log");
    std::fs::write(
        proj.join("src/lib.rs"),
        "pub fn one() -> i32 { 1 }\npub fn two() -> i32 { 2 }\n",
    )
    .unwrap();

    let mut mgr = VirtualEditorManager::new(base.join("journals"));
    let targets = update_target("src/lib.rs");

    // Open two concurrent sessions on the same file.
    mgr.open_buffer(
        "ws1",
        &proj,
        "t1",
        "agent-a",
        "src/lib.rs",
        &targets,
        None,
        1_000,
    )
    .unwrap();
    mgr.open_buffer(
        "ws1",
        &proj,
        "t2",
        "agent-b",
        "src/lib.rs",
        &targets,
        None,
        1_100,
    )
    .unwrap();

    mgr.patch_buffer_snippet(
        "ws1",
        "t1",
        None,
        "src/lib.rs",
        "one",
        "{ 1 }",
        "{ 10 }",
        None,
        2_000,
    )
    .unwrap();
    mgr.commit_ticket(
        "ws1",
        &proj,
        "t1",
        &targets,
        CommitOptions::default(),
        3_000,
    )
    .unwrap();

    // While t2 is still open on src/lib.rs, committed_log MUST be retained for rebasing.
    assert!(
        mgr.workspaces
            .get("ws1")
            .unwrap()
            .committed_log
            .contains_key("src/lib.rs")
    );

    // Once t2 finishes (discard or commit), orphan committed_log entry is automatically pruned.
    mgr.discard_buffer("ws1", "t2").unwrap();
    assert!(
        !mgr.workspaces
            .get("ws1")
            .unwrap()
            .committed_log
            .contains_key("src/lib.rs"),
        "orphan committed_log must be pruned when no active sessions reference the path"
    );

    std::fs::remove_dir_all(&base).ok();
}

#[test]
fn i2_a1_three_sequential_patches_preview_equals_committed_disk_bytes() {
    let (base, proj) = temp_workspace("i2-a1-multi-patch");
    let orig = concat!(
        "package main\n\n",
        "func first() int { return 1 }\n",
        "func second() int { return 2 }\n",
        "func third() int { return 3 }\n",
    );
    std::fs::write(proj.join("src/main.go"), orig).unwrap();

    let mut mgr = VirtualEditorManager::new(base.join("journals"));
    let targets = update_target("src/main.go");
    mgr.open_buffer(
        "ws1",
        &proj,
        "t1",
        "agent-a",
        "src/main.go",
        &targets,
        None,
        1_000,
    )
    .unwrap();

    // Three consecutive length-changing patches (each shifts downstream byte offsets).
    mgr.patch_buffer_snippet(
        "ws1",
        "t1",
        None,
        "src/main.go",
        "",
        "return 1",
        "return 100001",
        None,
        1_100,
    )
    .unwrap();
    mgr.patch_buffer_snippet(
        "ws1",
        "t1",
        None,
        "src/main.go",
        "",
        "return 2",
        "return 200002",
        None,
        1_200,
    )
    .unwrap();
    mgr.patch_buffer_snippet(
        "ws1",
        "t1",
        None,
        "src/main.go",
        "",
        "return 3",
        "return 300003",
        None,
        1_300,
    )
    .unwrap();

    let preview = mgr
        .preview_buffer("ws1", "t1", None, "src/main.go")
        .unwrap();
    let committed = mgr
        .commit_ticket(
            "ws1",
            &proj,
            "t1",
            &targets,
            CommitOptions::default(),
            1_400,
        )
        .unwrap();
    assert_eq!(committed.len(), 1);
    let disk = std::fs::read_to_string(proj.join("src/main.go")).unwrap();
    assert_eq!(
        preview, disk,
        "buffer.preview must be 100% byte-identical to disk after buffer.commit"
    );
    assert!(disk.contains("return 100001"));
    assert!(disk.contains("return 200002"));
    assert!(disk.contains("return 300003"));

    std::fs::remove_dir_all(&base).ok();
}

#[test]
fn i2_a2_zero_range_prepend_guard_and_whole_file_replace_mode() {
    let (base, proj) = temp_workspace("i2-a2-replace-guard");
    let orig = "pub fn old() -> i32 { 1 }\n";
    std::fs::write(proj.join("src/lib.rs"), orig).unwrap();

    let mut mgr = VirtualEditorManager::new(base.join("journals"));
    let targets = update_target("src/lib.rs");
    mgr.open_buffer(
        "ws1",
        &proj,
        "t1",
        "agent-a",
        "src/lib.rs",
        &targets,
        None,
        1_000,
    )
    .unwrap();

    // Guard rejects start=0, end=0 on non-empty update buffer without allow_prepend=true.
    let err = mgr
        .patch_buffer(
            "ws1",
            "t1",
            None,
            "src/lib.rs",
            "",
            0,
            0,
            "pub fn replaced() -> i32 { 2 }\n",
            None,
            false,
            1_100,
        )
        .unwrap_err();
    assert!(err.contains("refusing to prepend"), "err={err}");
    assert_eq!(
        mgr.preview_buffer("ws1", "t1", None, "src/lib.rs").unwrap(),
        orig,
        "rejected prepend must leave buffer untouched"
    );

    // Explicit whole-file replace replaces the entire file cleanly without prepending.
    let new_file = "pub fn replaced() -> i32 { 2 }\n";
    mgr.replace_buffer("ws1", "t1", None, "src/lib.rs", new_file, None, 1_200)
        .unwrap();
    let preview = mgr.preview_buffer("ws1", "t1", None, "src/lib.rs").unwrap();
    assert_eq!(preview, new_file);

    // Explicit allow_prepend=true still permits intentional header insertion at byte 0.
    mgr.patch_buffer(
        "ws1",
        "t1",
        None,
        "src/lib.rs",
        "",
        0,
        0,
        "// header\n",
        None,
        true,
        1_300,
    )
    .unwrap();
    let preview_with_header = mgr.preview_buffer("ws1", "t1", None, "src/lib.rs").unwrap();
    assert_eq!(
        preview_with_header,
        "// header\npub fn replaced() -> i32 { 2 }\n"
    );

    mgr.commit_ticket(
        "ws1",
        &proj,
        "t1",
        &targets,
        CommitOptions::default(),
        1_400,
    )
    .unwrap();
    assert_eq!(
        std::fs::read_to_string(proj.join("src/lib.rs")).unwrap(),
        preview_with_header
    );

    std::fs::remove_dir_all(&base).ok();
}

#[test]
fn i2_a3_preflight_fail_discard_reopen_repatch_commit_has_no_stale_conflict() {
    let (base, proj) = temp_workspace("i2-a3-stale-purge");
    let mut mgr = VirtualEditorManager::new(base.join("journals"));
    let create_targets = vec![
        FileTarget {
            path: "src/good.rs".to_string(),
            op: FileOp::Create,
            symbol: None,
        },
        FileTarget {
            path: "src/bad.rs".to_string(),
            op: FileOp::Create,
            symbol: None,
        },
    ];

    // Open two new files (both use unit `__file__`); one valid, one broken syntax.
    mgr.open_buffer(
        "ws1",
        &proj,
        "t1",
        "agent-a",
        "src/good.rs",
        &[create_targets[0].clone()],
        Some(true),
        1_000,
    )
    .unwrap();
    mgr.open_buffer(
        "ws1",
        &proj,
        "t1",
        "agent-a",
        "src/bad.rs",
        &[create_targets[1].clone()],
        Some(true),
        1_000,
    )
    .unwrap();

    mgr.replace_buffer(
        "ws1",
        "t1",
        None,
        "src/good.rs",
        "pub fn ok() -> i32 { 1 }\n",
        None,
        1_100,
    )
    .unwrap();
    mgr.replace_buffer(
        "ws1",
        "t1",
        None,
        "src/bad.rs",
        "pub fn broken( -> {\n",
        None,
        1_100,
    )
    .unwrap();

    // Commit fails preflight on src/bad.rs -> MUST NOT write src/good.rs or leave stale `__file__` units.
    let fail_err = mgr
        .commit_ticket(
            "ws1",
            &proj,
            "t1",
            &create_targets,
            CommitOptions::default(),
            1_200,
        )
        .unwrap_err();
    assert!(fail_err.contains("preflight failed"), "err={fail_err}");
    assert!(
        !proj.join("src/good.rs").exists(),
        "two-phase preflight failure must leave disk untouched"
    );

    // Discard -> reopen -> re-patch -> commit must succeed without `first-committer-wins`.
    mgr.discard_buffer("ws1", "t1").unwrap();
    mgr.open_buffer(
        "ws1",
        &proj,
        "t1",
        "agent-a",
        "src/good.rs",
        &[create_targets[0].clone()],
        Some(true),
        1_300,
    )
    .unwrap();
    mgr.open_buffer(
        "ws1",
        &proj,
        "t1",
        "agent-a",
        "src/bad.rs",
        &[create_targets[1].clone()],
        Some(true),
        1_300,
    )
    .unwrap();
    mgr.replace_buffer(
        "ws1",
        "t1",
        None,
        "src/good.rs",
        "pub fn ok() -> i32 { 1 }\n",
        None,
        1_400,
    )
    .unwrap();
    mgr.replace_buffer(
        "ws1",
        "t1",
        None,
        "src/bad.rs",
        "pub fn fixed() -> i32 { 2 }\n",
        None,
        1_400,
    )
    .unwrap();

    let committed = mgr
        .commit_ticket(
            "ws1",
            &proj,
            "t1",
            &create_targets,
            CommitOptions::default(),
            1_500,
        )
        .unwrap();
    assert_eq!(committed.len(), 2);
    assert_eq!(
        std::fs::read_to_string(proj.join("src/good.rs")).unwrap(),
        "pub fn ok() -> i32 { 1 }\n"
    );
    assert_eq!(
        std::fs::read_to_string(proj.join("src/bad.rs")).unwrap(),
        "pub fn fixed() -> i32 { 2 }\n"
    );

    std::fs::remove_dir_all(&base).ok();
}

#[test]
fn f42_copy_asset_to_workspace_enforces_boundaries_extensions_and_locks() {
    use mcp_studio_core::editor::commit::CopyConflictPolicy;
    use mcp_studio_core::editor::gate::Begin;

    let (base, proj) = temp_workspace("f42-asset-copy");
    let assets_img_dir = proj.join(".specs/raw-assets/images");
    let assets_raw_dir = proj.join(".specs/raw-assets/raws");
    std::fs::create_dir_all(&assets_img_dir).unwrap();
    std::fs::create_dir_all(&assets_raw_dir).unwrap();
    std::fs::create_dir_all(proj.join(".git")).unwrap();

    let png_bytes: Vec<u8> = [
        0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0xFF, 0x00, 0xEE, 0x11,
    ]
    .to_vec();
    let src_png = assets_img_dir.join("logo.png");
    std::fs::write(&src_png, &png_bytes).unwrap();

    let src_md = assets_raw_dir.join("guide.md");
    std::fs::write(
        &src_md, "# Guide
",
    )
    .unwrap();
    std::fs::write(
        proj.join("src/guide.md"),
        "# Existing
",
    )
    .unwrap();

    let mut mgr = VirtualEditorManager::new(base.join("journals"));
    let ignored = vec!["generated/".to_string()];

    // 1. Custom knowledge_dir (`.specs/`) rejected via `is_knowledges_path_in`.
    let err = mgr
        .copy_asset_to_workspace(
            "ws1",
            &proj,
            ".specs",
            &ignored,
            "t1",
            &src_png,
            "logo.png",
            ".specs/logo.png",
            CopyConflictPolicy::Reject,
            1_000,
        )
        .unwrap_err();
    assert!(err.contains(".specs/"), "expected .specs/ rejection: {err}");

    // 2. Forbidden directory rejected.
    let err = mgr
        .copy_asset_to_workspace(
            "ws1",
            &proj,
            ".specs",
            &ignored,
            "t1",
            &src_png,
            "logo.png",
            ".git/logo.png",
            CopyConflictPolicy::Reject,
            1_000,
        )
        .unwrap_err();
    assert!(err.contains("forbidden"), "{err}");

    // 3. ignored_paths rejected.
    let err = mgr
        .copy_asset_to_workspace(
            "ws1",
            &proj,
            ".specs",
            &ignored,
            "t1",
            &src_png,
            "logo.png",
            "generated/logo.png",
            CopyConflictPolicy::Reject,
            1_000,
        )
        .unwrap_err();
    assert!(err.contains("ignored_paths"), "{err}");

    // 4. Extension mismatch rejected (both different ext and missing ext).
    let err = mgr
        .copy_asset_to_workspace(
            "ws1",
            &proj,
            ".specs",
            &ignored,
            "t1",
            &src_png,
            "logo.png",
            "public/logo.js",
            CopyConflictPolicy::Reject,
            1_000,
        )
        .unwrap_err();
    assert!(err.contains("extension_mismatch"), "{err}");

    let err = mgr
        .copy_asset_to_workspace(
            "ws1",
            &proj,
            ".specs",
            &ignored,
            "t1",
            &src_png,
            "logo.png",
            "public/logo",
            CopyConflictPolicy::Reject,
            1_000,
        )
        .unwrap_err();
    assert!(err.contains("extension_mismatch"), "{err}");

    // 5. File opened in virtual buffer by another ticket rejected.
    let targets = update_target("src/guide.md");
    mgr.open_buffer(
        "ws1",
        &proj,
        "t_other",
        "agent-other",
        "src/guide.md",
        &targets,
        None,
        1_100,
    )
    .unwrap();
    let err = mgr
        .copy_asset_to_workspace(
            "ws1",
            &proj,
            ".specs",
            &ignored,
            "t1",
            &src_md,
            "guide.md",
            "src/guide.md",
            CopyConflictPolicy::Overwrite,
            1_200,
        )
        .unwrap_err();
    assert!(err.contains("opened in a virtual buffer"), "{err}");

    // 6. Destination held by QuiesceGate rejected.
    {
        let ws = mgr.ensure_workspace("ws1", &proj).unwrap();
        assert!(matches!(
            ws.pipeline
                .gate_mut()
                .begin("public/held.png", "t_other", 1_250),
            Begin::Acquired { .. }
        ));
    }
    let err = mgr
        .copy_asset_to_workspace(
            "ws1",
            &proj,
            ".specs",
            &ignored,
            "t1",
            &src_png,
            "logo.png",
            "public/held.png",
            CopyConflictPolicy::Reject,
            1_300,
        )
        .unwrap_err();
    assert!(err.contains("held"), "{err}");
    {
        let ws = mgr.ensure_workspace("ws1", &proj).unwrap();
        let _ = ws
            .pipeline
            .gate_mut()
            .finish("public/held.png", "t_other", 1_310);
    }

    // 7. Valid binary copy succeeds and leaves source untouched.
    let copied = mgr
        .copy_asset_to_workspace(
            "ws1",
            &proj,
            ".specs",
            &ignored,
            "t1",
            &src_png,
            "logo.png",
            "public/logo.png",
            CopyConflictPolicy::Reject,
            1_400,
        )
        .unwrap();
    assert_eq!(copied.dest_path, "public/logo.png");
    assert_eq!(copied.bytes, png_bytes.len() as u64);
    assert!(!copied.replaced);
    assert!(!copied.renamed);
    assert_eq!(
        std::fs::read(proj.join("public/logo.png")).unwrap(),
        png_bytes
    );
    assert_eq!(std::fs::read(&src_png).unwrap(), png_bytes);

    std::fs::remove_dir_all(&base).ok();
}

#[test]
fn aud_a2_04_read_bytes_distinguishes_not_found_from_io_error() {
    let (base, proj) = temp_workspace("aud-a2-04-read");
    let file_path = proj.join("src/ok.txt");
    std::fs::write(&file_path, b"hello").unwrap();
    assert_eq!(
        read_bytes_or_empty_if_not_found(&file_path, "src/ok.txt").unwrap(),
        b"hello"
    );

    let missing_path = proj.join("src/missing.txt");
    assert_eq!(
        read_bytes_or_empty_if_not_found(&missing_path, "src/missing.txt").unwrap(),
        Vec::<u8>::new()
    );

    // Reading a directory always fails with a non-NotFound I/O error (even as root).
    let dir_path = proj.join("src/is_a_dir");
    std::fs::create_dir_all(&dir_path).unwrap();
    let err = read_bytes_or_empty_if_not_found(&dir_path, "src/is_a_dir").unwrap_err();
    assert!(err.contains("failed reading 'src/is_a_dir'"), "{err}");

    std::fs::remove_dir_all(&base).ok();
}

#[test]
fn aud_a2_04_commit_delete_and_revert_propagate_non_not_found_io_errors() {
    let (base, proj) = temp_workspace("aud-a2-04-prov");
    let dir_target = proj.join("src/target.rs");
    std::fs::create_dir_all(&dir_target).unwrap();

    // 1. commit_ticket whole-file delete aborts with read error instead of hashing empty bytes.
    let mut mgr = VirtualEditorManager::new(base.join("journals"));
    let delete_manifest = vec![FileTarget {
        path: "src/target.rs".to_string(),
        op: FileOp::Delete,
        symbol: None,
    }];
    let del_err = mgr
        .commit_ticket(
            "ws1",
            &proj,
            "t_del",
            &delete_manifest,
            CommitOptions::default(),
            1_000,
        )
        .unwrap_err();
    assert!(
        del_err.contains("failed reading 'src/target.rs'"),
        "{del_err}"
    );
    assert!(
        dir_target.is_dir(),
        "directory must remain intact on read error"
    );

    // 2. revert_provenance_entry propagates non-NotFound I/O error even with force=true.
    let empty_hash = sha256_bytes(&[]);
    let entry_dir = ProvenanceEntry {
        id: 1,
        workspace_id: "ws1".into(),
        ticket_id: "t_rev".into(),
        agent_id: "agent-a".into(),
        mcp_session_id: None,
        model_entry_key: None,
        path: "src/target.rs".into(),
        op: "published".into(),
        before_hash: sha256_bytes(b"old"),
        after_hash: empty_hash.clone(),
        before_content: "old".into(),
        unified_diff: String::new(),
        created_at: 1,
        reverted_at: None,
    };
    let rev_err = revert_provenance_entry(&proj, &entry_dir, true).unwrap_err();
    assert!(
        rev_err.contains("failed reading 'src/target.rs'"),
        "{rev_err}"
    );

    // 3. revert_provenance_entry still treats NotFound cleanly as empty current bytes.
    let entry_missing = ProvenanceEntry {
        path: "src/already_removed.rs".into(),
        before_hash: empty_hash.clone(),
        after_hash: empty_hash.clone(),
        before_content: String::new(),
        ..entry_dir
    };
    let (new_hash, _diff, op) = revert_provenance_entry(&proj, &entry_missing, false).unwrap();
    assert_eq!(new_hash, empty_hash);
    assert_eq!(op, "deleted");

    std::fs::remove_dir_all(&base).ok();
}

#[cfg(unix)]
#[test]
fn aud_ci_02_symlink_and_canonical_project_dir_preserve_sessions_and_gate() {
    use mcp_studio_core::editor::commit::CopyConflictPolicy;
    use mcp_studio_core::editor::gate::Begin;

    let (base, proj) = temp_workspace("aud-ci-02-symlink");
    let proj_link = base.join("proj-link");
    std::os::unix::fs::symlink(&proj, &proj_link).unwrap();
    let canon_proj = std::fs::canonicalize(&proj).unwrap();

    std::fs::create_dir_all(proj.join("public")).unwrap();
    std::fs::write(proj.join("src/guide.md"), b"# old guide\n").unwrap();
    std::fs::write(proj.join("public/held.png"), b"oldpng").unwrap();

    let src_dir = base.join("raw");
    std::fs::create_dir_all(&src_dir).unwrap();
    let src_md = src_dir.join("guide.md");
    let src_png = src_dir.join("logo.png");
    std::fs::write(&src_md, b"# new\n").unwrap();
    std::fs::write(&src_png, b"\x89PNG\r\n\x1a\n").unwrap();

    let ignored: Vec<String> = Vec::new();
    let mut mgr = VirtualEditorManager::new(base.join("journals"));

    // Open session and acquire QuiesceGate hold through the symlink alias.
    let targets = update_target("src/guide.md");
    mgr.open_buffer(
        "ws1",
        &proj_link,
        "t_other",
        "agent-other",
        "src/guide.md",
        &targets,
        None,
        1_000,
    )
    .unwrap();
    {
        let ws = mgr.ensure_workspace("ws1", &proj_link).unwrap();
        assert!(matches!(
            ws.pipeline
                .gate_mut()
                .begin("public/held.png", "t_other", 1_050),
            Begin::Acquired { .. }
        ));
    }

    // Calling copy_asset_to_workspace with the canonical path must not wipe session or gate state.
    let err = mgr
        .copy_asset_to_workspace(
            "ws1",
            &canon_proj,
            ".specs",
            &ignored,
            "t1",
            &src_md,
            "guide.md",
            "src/guide.md",
            CopyConflictPolicy::Overwrite,
            1_100,
        )
        .unwrap_err();
    assert!(err.contains("opened in a virtual buffer"), "{err}");

    let err = mgr
        .copy_asset_to_workspace(
            "ws1",
            &canon_proj,
            ".specs",
            &ignored,
            "t1",
            &src_png,
            "logo.png",
            "public/held.png",
            CopyConflictPolicy::Overwrite,
            1_200,
        )
        .unwrap_err();
    assert!(err.contains("held"), "{err}");

    // Confirm both the session and QuiesceGate hold remain intact across both aliases.
    let ws = mgr.ensure_workspace("ws1", &proj_link).unwrap();
    assert!(
        ws.sessions
            .contains_key(&("t_other".to_string(), "src/guide.md".to_string()))
    );
    assert!(ws.pipeline.gate().is_held("public/held.png"));
    assert_eq!(ws.project_dir, canon_proj);

    std::fs::remove_dir_all(&base).ok();
}

#[test]
fn t_d40_2_open_target_buffers_for_ticket_covers_sessions_branches_restart_and_errors() {
    let (base, proj) = temp_workspace("d40-2-dirty-guard");
    let journals = base.join("journals");
    std::fs::write(
        proj.join("src/a.rs"),
        "pub fn a() -> i32 { 1 }
",
    )
    .unwrap();
    std::fs::write(
        proj.join("src/cold.rs"),
        "pub fn cold() -> i32 { 2 }
",
    )
    .unwrap();

    let mut mgr = VirtualEditorManager::new(journals.clone());
    let targets_a = update_target("src/a.rs");
    mgr.open_buffer(
        "ws1", &proj, "t1", "agent-a", "src/a.rs", &targets_a, None, 1_000,
    )
    .unwrap();

    // Open session detected with relative path normalization; disjoint path returns empty.
    assert_eq!(
        mgr.open_target_buffers_for_ticket(
            "ws1",
            "t1",
            &["./src/a.rs".to_string(), "src/other.rs".to_string()],
        )
        .unwrap(),
        vec!["src/a.rs".to_string()]
    );
    assert!(
        mgr.open_target_buffers_for_ticket("ws1", "t1", &["src/other.rs".to_string()])
            .unwrap()
            .is_empty()
    );

    // Create a CoW branch so branch-only dirty detection can be checked after removing the primary session.
    mgr.create_branch("ws1", "t1", Some("src/a.rs"), "exp", 1_100)
        .unwrap();
    assert_eq!(
        mgr.open_target_buffers_for_ticket("ws1", "t1", &["src/a.rs".to_string()])
            .unwrap(),
        vec!["src/a.rs".to_string()]
    );

    // Removing only the primary entry from sessions verifies branch-only detection.
    {
        let ws = mgr.workspaces.get_mut("ws1").unwrap();
        ws.sessions
            .remove(&("t1".to_string(), "src/a.rs".to_string()));
        let sid = session_store_id("t1", "src/a.rs");
        ws.store.discard(&sid).unwrap();
    }
    assert_eq!(
        mgr.open_target_buffers_for_ticket("ws1", "t1", &["src/a.rs".to_string()])
            .unwrap(),
        vec!["src/a.rs".to_string()]
    );

    // Discard cleans both session and branch state cleanly.
    mgr.discard_buffer("ws1", "t1").unwrap();
    assert!(
        mgr.open_target_buffers_for_ticket("ws1", "t1", &["src/a.rs".to_string()])
            .unwrap()
            .is_empty()
    );

    // Simulate post-restart cold manager: on-disk journal is still detected even before workspace load.
    let targets_cold = update_target("src/cold.rs");
    mgr.open_buffer(
        "ws1",
        &proj,
        "t_cold",
        "agent-a",
        "src/cold.rs",
        &targets_cold,
        None,
        1_200,
    )
    .unwrap();
    mgr.patch_buffer_snippet(
        "ws1",
        "t_cold",
        None,
        "src/cold.rs",
        "cold",
        "{ 2 }",
        "{ 22 }",
        None,
        1_300,
    )
    .unwrap();
    let restarted = VirtualEditorManager::new(journals.clone());
    assert_eq!(
        restarted
            .open_target_buffers_for_ticket("ws1", "t_cold", &["src/cold.rs".to_string()])
            .unwrap(),
        vec!["src/cold.rs".to_string()]
    );
    assert!(
        restarted
            .open_target_buffers_for_ticket("ws1", "t_cold", &["src/other.rs".to_string()])
            .unwrap()
            .is_empty()
    );

    // Corrupt hex and non-UTF-8 journal stems fail closed.
    let ws_journal_dir = journals.join("ws1");
    std::fs::write(ws_journal_dir.join("t_bad__f__nothex.journal"), b"").unwrap();
    let bad_err = restarted
        .open_target_buffers_for_ticket("ws1", "t_bad", &["src/a.rs".to_string()])
        .unwrap_err();
    assert!(bad_err.contains("corrupt buffer journal key"), "{bad_err}");

    std::fs::write(ws_journal_dir.join("t_utf8__f__ff.journal"), b"").unwrap();
    let utf8_err = restarted
        .open_target_buffers_for_ticket("ws1", "t_utf8", &["src/a.rs".to_string()])
        .unwrap_err();
    assert!(
        utf8_err.contains("non-UTF-8 buffer journal path"),
        "{utf8_err}"
    );

    std::fs::remove_dir_all(&base).ok();
}

#[test]
fn t_d40_4_strict_behavior_preserving_refactor_checks_moves_and_option_a_pub_surface() {
    let (base, proj) = temp_workspace("d40-4-strict-refactor");
    let orig = concat!(
        "pub fn api(x: i32) -> i32 { helper(x) }
",
        "fn helper(x: i32) -> i32 { x + 1 }
",
    );
    std::fs::write(proj.join("src/foo.rs"), orig).unwrap();

    let manifest = vec![
        FileTarget {
            op: FileOp::Update,
            path: "src/foo.rs".to_string(),
            symbol: None,
        },
        FileTarget {
            op: FileOp::Create,
            path: "src/foo_helpers.rs".to_string(),
            symbol: None,
        },
    ];
    let strict_opts = || CommitOptions {
        strict_behavior_preserving_refactor: true,
        ..CommitOptions::default()
    };

    let mut mgr = VirtualEditorManager::new(base.join("journals"));

    // 1. Partial commit (missing created file) is rejected.
    mgr.open_buffer(
        "ws1",
        &proj,
        "t_part",
        "a",
        "src/foo.rs",
        &manifest[..1],
        None,
        1_000,
    )
    .unwrap();
    mgr.replace_buffer(
        "ws1",
        "t_part",
        None,
        "src/foo.rs",
        "pub fn api(x: i32) -> i32 { x + 1 }
",
        None,
        1_001,
    )
    .unwrap();
    let err = mgr
        .commit_ticket("ws1", &proj, "t_part", &manifest, strict_opts(), 1_002)
        .unwrap_err();
    assert!(
        err.starts_with("refactor_not_behavior_preserving:"),
        "{err}"
    );
    assert!(err.contains("partial commit"), "{err}");

    let open_both = |mgr: &mut VirtualEditorManager, tid: &str, foo_src: &str, helper_src: &str| {
        mgr.open_buffer(
            "ws1",
            &proj,
            tid,
            "a",
            "src/foo.rs",
            &manifest[..1],
            None,
            2_000,
        )
        .unwrap();
        mgr.open_buffer(
            "ws1",
            &proj,
            tid,
            "a",
            "src/foo_helpers.rs",
            &manifest[1..],
            Some(true),
            2_000,
        )
        .unwrap();
        mgr.replace_buffer("ws1", tid, None, "src/foo.rs", foo_src, None, 2_001)
            .unwrap();
        mgr.replace_buffer(
            "ws1",
            tid,
            None,
            "src/foo_helpers.rs",
            helper_src,
            None,
            2_001,
        )
        .unwrap();
    };

    // 2. Duplicating symbol without removing from source is rejected.
    open_both(
        &mut mgr,
        "t_dup",
        orig,
        "fn helper(x: i32) -> i32 { x + 1 }
",
    );
    let err = mgr
        .commit_ticket("ws1", &proj, "t_dup", &manifest, strict_opts(), 2_002)
        .unwrap_err();
    assert!(
        err.starts_with("refactor_not_behavior_preserving:"),
        "{err}"
    );

    // 3. Option A strict: promoting private helper to pub(crate) or pub is rejected.
    open_both(
        &mut mgr,
        "t_pubcrate",
        "mod foo_helpers;
pub fn api(x: i32) -> i32 { foo_helpers::helper(x) }
",
        "pub(crate) fn helper(x: i32) -> i32 { x + 1 }
",
    );
    let err = mgr
        .commit_ticket("ws1", &proj, "t_pubcrate", &manifest, strict_opts(), 2_003)
        .unwrap_err();
    assert!(
        err.starts_with("refactor_not_behavior_preserving:"),
        "{err}"
    );
    assert!(err.contains("visibility surface changed"), "{err}");

    // 4. Adding a new public API symbol in the created file is rejected.
    open_both(
        &mut mgr,
        "t_newapi",
        "mod foo_helpers;
pub use foo_helpers::api;
fn helper(x: i32) -> i32 { x + 1 }
",
        "pub fn api(x: i32) -> i32 { x + 1 }
pub fn bonus() -> i32 { 9 }
",
    );
    let err = mgr
        .commit_ticket("ws1", &proj, "t_newapi", &manifest, strict_opts(), 2_004)
        .unwrap_err();
    assert!(
        err.starts_with("refactor_not_behavior_preserving:"),
        "{err}"
    );
    assert!(err.contains("bonus"), "{err}");

    // 5. Changing signature of moved public API is rejected.
    open_both(
        &mut mgr,
        "t_sig",
        "mod foo_helpers;
pub use foo_helpers::api;
fn helper(x: i32) -> i32 { x + 1 }
",
        "pub fn api(x: i64) -> i64 { x + 1 }
",
    );
    let err = mgr
        .commit_ticket("ws1", &proj, "t_sig", &manifest, strict_opts(), 2_005)
        .unwrap_err();
    assert!(
        err.starts_with("refactor_not_behavior_preserving:"),
        "{err}"
    );

    // 6. Clean move preserving exact public surface (via `pub use`) passes and writes disk.
    let new_foo = "mod foo_helpers;
pub use foo_helpers::api;
fn helper(x: i32) -> i32 { x + 1 }
";
    let new_helpers = "pub fn api(x: i32) -> i32 { x + 1 }
";
    open_both(&mut mgr, "t_ok", new_foo, new_helpers);
    let committed = mgr
        .commit_ticket("ws1", &proj, "t_ok", &manifest, strict_opts(), 2_006)
        .unwrap();
    assert_eq!(committed.len(), 2);
    assert_eq!(
        std::fs::read_to_string(proj.join("src/foo.rs")).unwrap(),
        new_foo
    );
    assert_eq!(
        std::fs::read_to_string(proj.join("src/foo_helpers.rs")).unwrap(),
        new_helpers
    );

    std::fs::remove_dir_all(&base).ok();
}

#[test]
fn t_d40_9_public_symbol_reexport_and_dangling_module_commit_guard() {
    let (base, proj) = temp_workspace("d40-9-contract-guard");
    let orig = concat!(
        "pub fn api(x: i32) -> i32 { helper(x) }\n",
        "fn helper(x: i32) -> i32 { x + 1 }\n",
    );
    std::fs::write(proj.join("src/foo.rs"), orig).unwrap();
    let expected_hash = mcp_studio_ast_engine::public_contract_hash_in(
        orig,
        "api",
        mcp_studio_ast_engine::AstLanguage::Rust,
    )
    .unwrap()
    .unwrap();
    let required = vec![RequiredPublicSymbol {
        owner_ticket_id: "t_parallel".to_string(),
        symbol: "api".to_string(),
        public_hash: expected_hash,
        origin_paths: vec!["src/foo.rs".to_string()],
    }];
    let opts = || CommitOptions {
        required_public_symbols: &required,
        ..CommitOptions::default()
    };
    let manifest = vec![
        FileTarget {
            op: FileOp::Update,
            path: "src/foo.rs".to_string(),
            symbol: None,
        },
        FileTarget {
            op: FileOp::Create,
            path: "src/foo_helpers.rs".to_string(),
            symbol: None,
        },
    ];
    let open_both = |mgr: &mut VirtualEditorManager, tid: &str, foo_src: &str, helper_src: &str| {
        mgr.open_buffer(
            "ws1",
            &proj,
            tid,
            "a",
            "src/foo.rs",
            &manifest[..1],
            None,
            1_000,
        )
        .unwrap();
        mgr.open_buffer(
            "ws1",
            &proj,
            tid,
            "a",
            "src/foo_helpers.rs",
            &manifest[1..],
            Some(true),
            1_000,
        )
        .unwrap();
        mgr.replace_buffer("ws1", tid, None, "src/foo.rs", foo_src, None, 1_001)
            .unwrap();
        mgr.replace_buffer(
            "ws1",
            tid,
            None,
            "src/foo_helpers.rs",
            helper_src,
            None,
            1_001,
        )
        .unwrap();
    };
    let mut mgr = VirtualEditorManager::new(base.join("journals"));

    // 1. Moving `api` without keeping a public definition/re-export is rejected before disk write.
    open_both(
        &mut mgr,
        "t_missing",
        "mod foo_helpers;\nfn helper(x: i32) -> i32 { x + 1 }\n",
        "pub fn api(x: i32) -> i32 { x + 1 }\n",
    );
    let err = mgr
        .commit_ticket("ws1", &proj, "t_missing", &manifest, opts(), 1_002)
        .unwrap_err();
    assert!(err.starts_with("public_contract_violation:"), "{err}");
    assert!(err.contains("api") && err.contains("t_parallel"), "{err}");
    assert_eq!(
        std::fs::read_to_string(proj.join("src/foo.rs")).unwrap(),
        orig
    );
    assert!(!proj.join("src/foo_helpers.rs").exists());

    // 2. Changing the public signature/hash is rejected.
    open_both(
        &mut mgr,
        "t_hash",
        "pub fn api(x: i64) -> i64 { x + 1 }\n",
        "pub fn api(x: i32) -> i32 { x + 1 }\n",
    );
    let err = mgr
        .commit_ticket("ws1", &proj, "t_hash", &manifest, opts(), 1_003)
        .unwrap_err();
    assert!(err.starts_with("public_contract_violation:"), "{err}");
    assert!(err.contains("hash"), "{err}");

    // 3. Valid `pub use` re-export keeps the contract compatible, but a dangling module
    //    declaration in the same commit fails closed.
    open_both(
        &mut mgr,
        "t_dangle",
        "mod ghost_module;\nmod foo_helpers;\npub use foo_helpers::api;\nfn helper(x: i32) -> i32 { x + 1 }\n",
        "pub fn api(x: i32) -> i32 { x + 1 }\n",
    );
    let err = mgr
        .commit_ticket("ws1", &proj, "t_dangle", &manifest, opts(), 1_004)
        .unwrap_err();
    assert!(err.starts_with("dangling_module_reference:"), "{err}");
    assert!(err.contains("ghost_module"), "{err}");
    assert_eq!(
        std::fs::read_to_string(proj.join("src/foo.rs")).unwrap(),
        orig
    );

    // 4. Valid `pub use` re-export passes and persists both files.
    let clean_foo =
        "mod foo_helpers;\npub use foo_helpers::api;\nfn helper(x: i32) -> i32 { x + 1 }\n";
    let clean_helpers = "pub fn api(x: i32) -> i32 { x + 1 }\n";
    open_both(&mut mgr, "t_ok", clean_foo, clean_helpers);
    let committed = mgr
        .commit_ticket("ws1", &proj, "t_ok", &manifest, opts(), 1_005)
        .unwrap();
    assert_eq!(committed.len(), 2);
    assert_eq!(
        std::fs::read_to_string(proj.join("src/foo.rs")).unwrap(),
        clean_foo
    );
    assert_eq!(
        std::fs::read_to_string(proj.join("src/foo_helpers.rs")).unwrap(),
        clean_helpers
    );

    // 5. TypeScript `export { ... } from` re-export is accepted for active parallel contracts.
    let ts_orig = "export function widget(x: number): number { return x; }\n";
    std::fs::write(proj.join("src/ui.ts"), ts_orig).unwrap();
    let ts_hash = mcp_studio_ast_engine::public_contract_hash_in(
        ts_orig,
        "widget",
        mcp_studio_ast_engine::AstLanguage::TypeScript,
    )
    .unwrap()
    .unwrap();
    let ts_required = vec![RequiredPublicSymbol {
        owner_ticket_id: "t_parallel_ts".to_string(),
        symbol: "widget".to_string(),
        public_hash: ts_hash,
        origin_paths: vec!["src/ui.ts".to_string()],
    }];
    let ts_opts = || CommitOptions {
        required_public_symbols: &ts_required,
        ..CommitOptions::default()
    };
    let ts_manifest = vec![
        FileTarget {
            op: FileOp::Update,
            path: "src/ui.ts".to_string(),
            symbol: None,
        },
        FileTarget {
            op: FileOp::Create,
            path: "src/ui_helpers.ts".to_string(),
            symbol: None,
        },
    ];
    mgr.open_buffer(
        "ws1",
        &proj,
        "t_ts_missing",
        "a",
        "src/ui.ts",
        &ts_manifest[..1],
        None,
        2_000,
    )
    .unwrap();
    mgr.open_buffer(
        "ws1",
        &proj,
        "t_ts_missing",
        "a",
        "src/ui_helpers.ts",
        &ts_manifest[1..],
        Some(true),
        2_000,
    )
    .unwrap();
    mgr.replace_buffer(
        "ws1",
        "t_ts_missing",
        None,
        "src/ui.ts",
        "export const other = 1;\n",
        None,
        2_001,
    )
    .unwrap();
    mgr.replace_buffer(
        "ws1",
        "t_ts_missing",
        None,
        "src/ui_helpers.ts",
        ts_orig,
        None,
        2_001,
    )
    .unwrap();
    let err = mgr
        .commit_ticket("ws1", &proj, "t_ts_missing", &ts_manifest, ts_opts(), 2_002)
        .unwrap_err();
    assert!(err.starts_with("public_contract_violation:"), "{err}");
    assert!(err.contains("widget"), "{err}");

    mgr.open_buffer(
        "ws1",
        &proj,
        "t_ts_ok",
        "a",
        "src/ui.ts",
        &ts_manifest[..1],
        None,
        2_003,
    )
    .unwrap();
    mgr.open_buffer(
        "ws1",
        &proj,
        "t_ts_ok",
        "a",
        "src/ui_helpers.ts",
        &ts_manifest[1..],
        Some(true),
        2_003,
    )
    .unwrap();
    mgr.replace_buffer(
        "ws1",
        "t_ts_ok",
        None,
        "src/ui.ts",
        "export { widget } from './ui_helpers';\n",
        None,
        2_004,
    )
    .unwrap();
    mgr.replace_buffer(
        "ws1",
        "t_ts_ok",
        None,
        "src/ui_helpers.ts",
        ts_orig,
        None,
        2_004,
    )
    .unwrap();
    let committed = mgr
        .commit_ticket("ws1", &proj, "t_ts_ok", &ts_manifest, ts_opts(), 2_005)
        .unwrap();
    assert_eq!(committed.len(), 2);
    assert_eq!(
        std::fs::read_to_string(proj.join("src/ui.ts")).unwrap(),
        "export { widget } from './ui_helpers';\n"
    );

    std::fs::remove_dir_all(&base).ok();
}

#[test]
fn t_d40_9_contract_guard_scopes_to_touched_chains_and_checks_dangling_boundaries() {
    let (base, proj) = temp_workspace("d40-9-scope-boundary");
    let facade_src = "mod facade_impl;\npub use facade_impl::api;\n";
    let impl_src = "pub fn api(x: i32) -> i32 { x + 1 }\n";
    std::fs::write(proj.join("src/facade.rs"), facade_src).unwrap();
    std::fs::write(proj.join("src/facade_impl.rs"), impl_src).unwrap();
    std::fs::write(
        proj.join("src/unrelated.rs"),
        "pub fn solo() -> i32 { 1 }\n",
    )
    .unwrap();
    std::fs::write(proj.join("src/foo.rs"), "pub fn f() {}\n").unwrap();
    std::fs::write(proj.join("src/caller_prefix.rs"), "use crate::foobar::x;\n").unwrap();

    let api_hash = mcp_studio_ast_engine::public_contract_hash_in(
        impl_src,
        "api",
        mcp_studio_ast_engine::AstLanguage::Rust,
    )
    .unwrap()
    .unwrap();
    let required = vec![
        RequiredPublicSymbol {
            owner_ticket_id: "t_pending_other".to_string(),
            symbol: "not_yet_written".to_string(),
            public_hash: "abc".to_string(),
            origin_paths: vec!["src/other_pending.rs".to_string()],
        },
        RequiredPublicSymbol {
            owner_ticket_id: "t_facade".to_string(),
            symbol: "api".to_string(),
            public_hash: api_hash,
            origin_paths: vec!["src/facade.rs".to_string()],
        },
    ];
    let opts = CommitOptions {
        required_public_symbols: &required,
        ..CommitOptions::default()
    };
    let mut mgr = VirtualEditorManager::new(base.join("journals"));

    // 1. Unrelated commit succeeds even when another active ticket's pending contract is missing.
    let unrel_manifest = vec![FileTarget {
        op: FileOp::Update,
        path: "src/unrelated.rs".to_string(),
        symbol: None,
    }];
    mgr.open_buffer(
        "ws1",
        &proj,
        "t_unrel",
        "a",
        "src/unrelated.rs",
        &unrel_manifest,
        None,
        1_000,
    )
    .unwrap();
    mgr.replace_buffer(
        "ws1",
        "t_unrel",
        None,
        "src/unrelated.rs",
        "pub fn solo() -> i32 { 2 }\n",
        None,
        1_001,
    )
    .unwrap();
    assert_eq!(
        mgr.commit_ticket("ws1", &proj, "t_unrel", &unrel_manifest, opts, 1_002)
            .unwrap()
            .len(),
        1
    );

    // 2. Transitive re-export target edits are still enforced even when `src/facade.rs` is untouched.
    let impl_manifest = vec![FileTarget {
        op: FileOp::Update,
        path: "src/facade_impl.rs".to_string(),
        symbol: None,
    }];
    mgr.open_buffer(
        "ws1",
        &proj,
        "t_break_impl",
        "a",
        "src/facade_impl.rs",
        &impl_manifest,
        None,
        1_010,
    )
    .unwrap();
    mgr.replace_buffer(
        "ws1",
        "t_break_impl",
        None,
        "src/facade_impl.rs",
        "pub fn api(x: i64) -> i64 { x + 1 }\n",
        None,
        1_011,
    )
    .unwrap();
    let opts2 = CommitOptions {
        required_public_symbols: &required,
        ..CommitOptions::default()
    };
    let err = mgr
        .commit_ticket("ws1", &proj, "t_break_impl", &impl_manifest, opts2, 1_012)
        .unwrap_err();
    assert!(err.starts_with("public_contract_violation:"), "{err}");
    assert!(err.contains("api") && err.contains("t_facade"), "{err}");

    // 3. Dangling module matcher respects identifier boundaries (`crate::foobar` is not `foo`)
    //    and still catches `mod foo;` inside inline module blocks.
    assert!(find_dangling_rust_module_refs(&proj, "src/foo.rs", &[]).is_empty());
    std::fs::write(
        proj.join("src/caller_real.rs"),
        "pub mod parent { pub(crate) mod foo; }\n",
    )
    .unwrap();
    let hits = find_dangling_rust_module_refs(&proj, "src/foo.rs", &[]);
    assert_eq!(hits, vec!["src/caller_real.rs:1".to_string()]);

    std::fs::remove_dir_all(&base).ok();
}
