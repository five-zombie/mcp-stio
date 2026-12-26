use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::*;
use std::io::Cursor;

fn temp_project(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "mcp-raw-assets-{tag}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn build_minimal_zip_with_sizes(entries: &[(&str, &[u8], u32, u32)]) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut central = Vec::new();
    for (name, payload, comp_size, uncomp_size) in entries {
        let local_offset = buf.len() as u32;
        let name_bytes = name.as_bytes();
        // Local file header (30-byte fixed header, store method = 0)
        buf.extend_from_slice(&[0x50, 0x4B, 0x03, 0x04]); // 0..4 sig
        buf.extend_from_slice(&20_u16.to_le_bytes()); // 4..6 version needed
        buf.extend_from_slice(&0_u16.to_le_bytes()); // 6..8 flags
        buf.extend_from_slice(&0_u16.to_le_bytes()); // 8..10 method
        buf.extend_from_slice(&0_u16.to_le_bytes()); // 10..12 mod time
        buf.extend_from_slice(&0_u16.to_le_bytes()); // 12..14 mod date
        buf.extend_from_slice(&0_u32.to_le_bytes()); // 14..18 crc32
        buf.extend_from_slice(&(payload.len() as u32).to_le_bytes()); // 18..22 comp
        buf.extend_from_slice(&(payload.len() as u32).to_le_bytes()); // 22..26 uncomp
        buf.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes()); // 26..28 name len
        buf.extend_from_slice(&0_u16.to_le_bytes()); // 28..30 extra len
        buf.extend_from_slice(name_bytes);
        buf.extend_from_slice(payload);

        // Central directory entry (exact 46-byte fixed header before name)
        central.extend_from_slice(&[0x50, 0x4B, 0x01, 0x02]); // 0..4 sig
        central.extend_from_slice(&20_u16.to_le_bytes()); // 4..6 version made by
        central.extend_from_slice(&20_u16.to_le_bytes()); // 6..8 version needed
        central.extend_from_slice(&0_u16.to_le_bytes()); // 8..10 flags
        central.extend_from_slice(&0_u16.to_le_bytes()); // 10..12 method
        central.extend_from_slice(&0_u16.to_le_bytes()); // 12..14 mod time
        central.extend_from_slice(&0_u16.to_le_bytes()); // 14..16 mod date
        central.extend_from_slice(&0_u32.to_le_bytes()); // 16..20 crc32
        central.extend_from_slice(&comp_size.to_le_bytes()); // 20..24 comp size
        central.extend_from_slice(&uncomp_size.to_le_bytes()); // 24..28 uncomp size
        central.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes()); // 28..30 name len
        central.extend_from_slice(&0_u16.to_le_bytes()); // 30..32 extra len
        central.extend_from_slice(&0_u16.to_le_bytes()); // 32..34 comment len
        central.extend_from_slice(&0_u16.to_le_bytes()); // 34..36 disk start
        central.extend_from_slice(&0_u16.to_le_bytes()); // 36..38 internal attrs
        central.extend_from_slice(&0_u32.to_le_bytes()); // 38..42 external attrs
        central.extend_from_slice(&local_offset.to_le_bytes()); // 42..46 local header offset
        central.extend_from_slice(name_bytes);
    }
    let cd_offset = buf.len() as u32;
    let cd_size = central.len() as u32;
    buf.extend_from_slice(&central);
    // EOCD (22 bytes)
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

fn build_minimal_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let sized: Vec<(&str, &[u8], u32, u32)> = entries
        .iter()
        .map(|(n, p)| (*n, *p, p.len() as u32, p.len() as u32))
        .collect();
    build_minimal_zip_with_sizes(&sized)
}

#[test]
fn ingest_accepts_valid_categories_and_conflict_policies() {
    let proj = temp_project("valid");
    let png = b"\x89PNG\r\n\x1a\nfake-png-body";
    let e1 = ingest_asset_stream(
        &proj,
        ".knowledges",
        AssetCategory::Images,
        "logo.png",
        AssetIngestOptions {
            conflict_policy: ConflictPolicy::Reject,
            expected_sha256: None,
            quota_bytes: DEFAULT_WORKSPACE_QUOTA_BYTES,
        },
        Cursor::new(png),
    )
    .unwrap();
    assert_eq!(e1.path, ".knowledges/raw-assets/images/logo.png");
    assert_eq!(e1.mime_type, "image/png");

    // Default conflict rejects with Conflict.
    let err = ingest_asset_stream(
        &proj,
        ".knowledges",
        AssetCategory::Images,
        "logo.png",
        AssetIngestOptions {
            conflict_policy: ConflictPolicy::Reject,
            expected_sha256: None,
            quota_bytes: DEFAULT_WORKSPACE_QUOTA_BYTES,
        },
        Cursor::new(png),
    )
    .unwrap_err();
    assert!(matches!(err, AssetError::Conflict(_)));

    // Rename creates logo-1.png.
    let e2 = ingest_asset_stream(
        &proj,
        ".knowledges",
        AssetCategory::Images,
        "logo.png",
        AssetIngestOptions {
            conflict_policy: ConflictPolicy::Rename,
            expected_sha256: None,
            quota_bytes: DEFAULT_WORKSPACE_QUOTA_BYTES,
        },
        Cursor::new(png),
    )
    .unwrap();
    assert_eq!(e2.filename, "logo-1.png");

    // Overwrite succeeds.
    let e3 = ingest_asset_stream(
        &proj,
        ".knowledges",
        AssetCategory::Images,
        "logo.png",
        AssetIngestOptions {
            conflict_policy: ConflictPolicy::Overwrite,
            expected_sha256: None,
            quota_bytes: DEFAULT_WORKSPACE_QUOTA_BYTES,
        },
        Cursor::new(png),
    )
    .unwrap();
    assert_eq!(e3.filename, "logo.png");

    // Valid .mov video and .xlsx spreadsheet.
    let mov = b"\x00\x00\x00\x14ftypqt  \x00\x00\x02\x00";
    let ev = ingest_asset_stream(
        &proj,
        ".knowledges",
        AssetCategory::Videos,
        "clip.mov",
        AssetIngestOptions {
            conflict_policy: ConflictPolicy::Reject,
            expected_sha256: None,
            quota_bytes: DEFAULT_WORKSPACE_QUOTA_BYTES,
        },
        Cursor::new(mov),
    )
    .unwrap();
    assert_eq!(ev.mime_type, "video/quicktime");

    let xlsx = build_minimal_zip(&[
        ("[Content_Types].xml", b"<Types/>"),
        ("xl/workbook.xml", b"<workbook/>"),
    ]);
    let ex = ingest_asset_stream(
        &proj,
        ".knowledges",
        AssetCategory::Raws,
        "sheet.xlsx",
        AssetIngestOptions {
            conflict_policy: ConflictPolicy::Reject,
            expected_sha256: None,
            quota_bytes: DEFAULT_WORKSPACE_QUOTA_BYTES,
        },
        Cursor::new(xlsx),
    )
    .unwrap();
    assert_eq!(ex.category, AssetCategory::Raws);

    // Excluded from knowledges::list_knowledge_files_in.
    let knl_files = crate::knowledges::list_knowledge_files_in(&proj, ".knowledges").unwrap();
    assert!(
        knl_files.is_empty(),
        "raw-assets must be excluded: {knl_files:?}"
    );

    mcp_studio_core::remove_temp_dir(&proj);
}

#[test]
fn ingest_rejects_binaries_macros_spoofing_and_traversal() {
    let proj = temp_project("reject");
    // Executable / archive denied.
    let err = ingest_asset_stream(
        &proj,
        ".knowledges",
        AssetCategory::Raws,
        "payload.exe",
        AssetIngestOptions {
            conflict_policy: ConflictPolicy::Reject,
            expected_sha256: None,
            quota_bytes: DEFAULT_WORKSPACE_QUOTA_BYTES,
        },
        Cursor::new(b"MZ-fake"),
    )
    .unwrap_err();
    assert!(matches!(err, AssetError::UnsupportedMediaType(_)));

    // Macro-enabled OOXML rejected.
    let macro_docx = build_minimal_zip(&[
        ("[Content_Types].xml", b"<Types/>"),
        ("word/document.xml", b"<doc/>"),
        ("word/vbaProject.bin", b"macro"),
    ]);
    let err = ingest_asset_stream(
        &proj,
        ".knowledges",
        AssetCategory::Raws,
        "bad.docx",
        AssetIngestOptions {
            conflict_policy: ConflictPolicy::Reject,
            expected_sha256: None,
            quota_bytes: DEFAULT_WORKSPACE_QUOTA_BYTES,
        },
        Cursor::new(macro_docx),
    )
    .unwrap_err();
    assert!(
        matches!(err, AssetError::InvalidAsset(ref m) if m.contains("macro")),
        "expected macro rejection, got: {err:?}"
    );

    // Spoofed PNG rejected.
    let err = ingest_asset_stream(
        &proj,
        ".knowledges",
        AssetCategory::Images,
        "fake.png",
        AssetIngestOptions {
            conflict_policy: ConflictPolicy::Reject,
            expected_sha256: None,
            quota_bytes: DEFAULT_WORKSPACE_QUOTA_BYTES,
        },
        Cursor::new(b"not-a-png"),
    )
    .unwrap_err();
    assert!(matches!(err, AssetError::InvalidAsset(_)));

    // Path traversal in filename rejected.
    let err = ingest_asset_stream(
        &proj,
        ".knowledges",
        AssetCategory::Images,
        "../evil.png",
        AssetIngestOptions {
            conflict_policy: ConflictPolicy::Reject,
            expected_sha256: None,
            quota_bytes: DEFAULT_WORKSPACE_QUOTA_BYTES,
        },
        Cursor::new(b"\x89PNG\r\n\x1a\n"),
    )
    .unwrap_err();
    assert!(matches!(err, AssetError::InvalidParams(_)));

    mcp_studio_core::remove_temp_dir(&proj);
}

#[test]
fn cleanup_orphan_tmp_and_delete_asset() {
    let proj = temp_project("tmp-del");
    let assets_root = ensure_raw_assets_dirs(&proj, ".knowledges").unwrap();
    let orphan = assets_root.join("images/.upload-999-1.tmp");
    fs::write(&orphan, b"partial").unwrap();
    let removed = cleanup_orphan_temp_files(&proj, ".knowledges", Duration::from_secs(0)).unwrap();
    assert_eq!(removed, 1);
    assert!(!orphan.exists());

    let entry = ingest_asset_stream(
        &proj,
        ".knowledges",
        AssetCategory::Svgs,
        "icon.svg",
        AssetIngestOptions {
            conflict_policy: ConflictPolicy::Reject,
            expected_sha256: None,
            quota_bytes: DEFAULT_WORKSPACE_QUOTA_BYTES,
        },
        Cursor::new(b"<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>"),
    )
    .unwrap();
    let (list, quota) = list_assets(
        &proj,
        ".knowledges",
        None,
        None,
        None,
        DEFAULT_WORKSPACE_QUOTA_BYTES,
    )
    .unwrap();
    assert_eq!(list.len(), 1);
    assert!(quota.used_bytes > 0);

    let deleted = delete_asset(&proj, ".knowledges", &entry.path).unwrap();
    assert_eq!(deleted.path, entry.path);
    assert!(!Path::new(&assets_root).join("svgs/icon.svg").exists());

    mcp_studio_core::remove_temp_dir(&proj);
}

#[test]
fn ingest_enforces_category_limits_and_workspace_quota() {
    let proj = temp_project("quota");
    let big_svg = vec![b'a'; (MAX_SVG_BYTES as usize) + 1];
    let err = ingest_asset_stream(
        &proj,
        ".knowledges",
        AssetCategory::Svgs,
        "too-big.svg",
        AssetIngestOptions {
            conflict_policy: ConflictPolicy::Reject,
            expected_sha256: None,
            quota_bytes: DEFAULT_WORKSPACE_QUOTA_BYTES,
        },
        Cursor::new(big_svg),
    )
    .unwrap_err();
    assert!(matches!(err, AssetError::PayloadTooLarge(_)));

    let png = b"\x89PNG\r\n\x1a\n12345678";
    let err = ingest_asset_stream(
        &proj,
        ".knowledges",
        AssetCategory::Images,
        "logo.png",
        AssetIngestOptions {
            conflict_policy: ConflictPolicy::Reject,
            expected_sha256: None,
            quota_bytes: 4,
        },
        Cursor::new(png),
    )
    .unwrap_err();
    assert!(matches!(err, AssetError::QuotaExceeded(_)));

    mcp_studio_core::remove_temp_dir(&proj);
}

#[test]
fn t42_1_zip_bombs_odf_mimetype_utf8_svg_rename_symlink_and_knl_exclusion() {
    let proj = temp_project("t42-1-extra");
    let opts = AssetIngestOptions {
        conflict_policy: ConflictPolicy::Reject,
        expected_sha256: None,
        quota_bytes: DEFAULT_WORKSPACE_QUOTA_BYTES,
    };

    // Valid ODF spreadsheet (.ods) accepted; mismatched mimetype rejected.
    let valid_ods = build_minimal_zip(&[
        (
            "mimetype",
            b"application/vnd.oasis.opendocument.spreadsheet",
        ),
        ("content.xml", b"<office:document-content/>"),
    ]);
    ingest_asset_stream(
        &proj,
        ".knowledges",
        AssetCategory::Raws,
        "data.ods",
        opts,
        Cursor::new(valid_ods),
    )
    .unwrap();

    let bad_ods = build_minimal_zip(&[
        ("mimetype", b"application/vnd.oasis.opendocument.text"),
        ("content.xml", b"<office:document-content/>"),
    ]);
    let err = ingest_asset_stream(
        &proj,
        ".knowledges",
        AssetCategory::Raws,
        "wrong.ods",
        opts,
        Cursor::new(bad_ods),
    )
    .unwrap_err();
    assert!(matches!(err, AssetError::InvalidAsset(ref m) if m.contains("mimetype")));

    // Zip bomb: single entry > 16 MiB.
    let bomb_entry = build_minimal_zip_with_sizes(&[
        ("[Content_Types].xml", b"<Types/>", 10, 10),
        ("xl/big.xml", b"x", 1000, (16 * 1024 * 1024) + 1),
    ]);
    let err = ingest_asset_stream(
        &proj,
        ".knowledges",
        AssetCategory::Raws,
        "bomb-entry.xlsx",
        opts,
        Cursor::new(bomb_entry),
    )
    .unwrap_err();
    assert!(matches!(err, AssetError::InvalidAsset(ref m) if m.contains("entry exceeds")));

    // Zip bomb: compression ratio > 100:1.
    let bomb_ratio = build_minimal_zip_with_sizes(&[
        ("[Content_Types].xml", b"<Types/>", 10, 10),
        ("word/document.xml", b"x", 10, 20_000),
    ]);
    let err = ingest_asset_stream(
        &proj,
        ".knowledges",
        AssetCategory::Raws,
        "bomb-ratio.docx",
        opts,
        Cursor::new(bomb_ratio),
    )
    .unwrap_err();
    assert!(matches!(err, AssetError::InvalidAsset(ref m) if m.contains("ratio")));

    // Zip bomb: entry count > 2048.
    let many: Vec<(String, &'static [u8])> = (0..2049)
        .map(|i| (format!("xl/s{i}.xml"), b"a".as_slice()))
        .collect();
    let many_refs: Vec<(&str, &[u8])> = many.iter().map(|(n, p)| (n.as_str(), *p)).collect();
    let bomb_count = build_minimal_zip(&many_refs);
    let err = ingest_asset_stream(
        &proj,
        ".knowledges",
        AssetCategory::Raws,
        "bomb-count.xlsx",
        opts,
        Cursor::new(bomb_count),
    )
    .unwrap_err();
    assert!(matches!(err, AssetError::InvalidAsset(ref m) if m.contains("entry count")));

    // ZIP entry path traversal rejected.
    let bad_zip = build_minimal_zip(&[
        ("[Content_Types].xml", b"<Types/>"),
        ("word/../evil.xml", b"x"),
    ]);
    let err = ingest_asset_stream(
        &proj,
        ".knowledges",
        AssetCategory::Raws,
        "trav.docx",
        opts,
        Cursor::new(bad_zip),
    )
    .unwrap_err();
    assert!(matches!(err, AssetError::InvalidAsset(ref m) if m.contains("unsafe path")));

    // SVG with >64-byte comment before <svg and multibyte UTF-8 across byte 64 succeeds.
    let svg_doc = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><!-- {} ééé --><svg xmlns=\"http://www.w3.org/2000/svg\"/>",
        "x".repeat(70)
    );
    ingest_asset_stream(
        &proj,
        ".knowledges",
        AssetCategory::Svgs,
        "long-header.svg",
        opts,
        Cursor::new(svg_doc.as_bytes()),
    )
    .unwrap();

    // Rename asset works and rejects extension change / conflict.
    let (_, renamed) = rename_asset(
        &proj,
        ".knowledges",
        ".knowledges/raw-assets/svgs/long-header.svg",
        "renamed.svg",
    )
    .unwrap();
    assert_eq!(renamed.filename, "renamed.svg");
    let err = rename_asset(&proj, ".knowledges", &renamed.path, "bad.png").unwrap_err();
    assert!(matches!(
        err,
        AssetError::UnsupportedMediaType(_) | AssetError::InvalidParams(_)
    ));

    // Legacy Office (.doc, .xls, .ppt) & macro (.docm, .xlsm, .pptm) & archives rejected.
    for bad in [
        "a.doc", "a.xls", "a.ppt", "a.docm", "a.xlsm", "a.pptm", "a.zip", "a.elf",
    ] {
        let err = ingest_asset_stream(
            &proj,
            ".knowledges",
            AssetCategory::Raws,
            bad,
            opts,
            Cursor::new(b"data"),
        )
        .unwrap_err();
        assert!(
            matches!(err, AssetError::UnsupportedMediaType(_)),
            "failed for {bad}"
        );
    }

    // MP4 with bogus brand rejected; valid isom accepted.
    let bad_mp4 = b"\x00\x00\x00\x14ftypFAKE\x00\x00\x02\x00";
    let err = ingest_asset_stream(
        &proj,
        ".knowledges",
        AssetCategory::Videos,
        "bad.mp4",
        opts,
        Cursor::new(bad_mp4),
    )
    .unwrap_err();
    assert!(matches!(err, AssetError::InvalidAsset(_)));

    let good_mp4 = b"\x00\x00\x00\x14ftypisom\x00\x00\x02\x00";
    ingest_asset_stream(
        &proj,
        ".knowledges",
        AssetCategory::Videos,
        "ok.mp4",
        opts,
        Cursor::new(good_mp4),
    )
    .unwrap();

    // Symlink escape rejected.
    #[cfg(unix)]
    {
        let outside = temp_project("outside-secret");
        let secret_file = outside.join("secret.png");
        fs::write(&secret_file, b"\x89PNG\r\n\x1a\nsecret").unwrap();
        let link = proj.join(".knowledges/raw-assets/images/escape.png");
        std::os::unix::fs::symlink(&secret_file, &link).unwrap();
        let err =
            resolve_asset_path(&proj, ".knowledges", "raw-assets/images/escape.png").unwrap_err();
        assert!(matches!(err, AssetError::Boundary(_)));
        mcp_studio_core::remove_temp_dir(&outside);
    }

    // Level-1 raw-assets excluded from knowledges::list_knowledge_files_in,
    // while nested .knowledges/docs/raw-assets/keep.md stays visible.
    fs::create_dir_all(proj.join(".knowledges/docs/raw-assets")).unwrap();
    fs::write(proj.join(".knowledges/docs/raw-assets/keep.md"), "# keep").unwrap();
    let knl_files = crate::knowledges::list_knowledge_files_in(&proj, ".knowledges").unwrap();
    assert_eq!(knl_files, vec![".knowledges/docs/raw-assets/keep.md"]);

    mcp_studio_core::remove_temp_dir(&proj);
}

#[test]
fn glb_and_extra_raw_extensions_validation_and_persistence() {
    let proj = temp_project("glb-extra-exts");

    // 1. Valid GLB v2 passes under `raws` and is download-only.
    let mut valid_glb = Vec::new();
    valid_glb.extend_from_slice(b"glTF");
    valid_glb.extend_from_slice(&2u32.to_le_bytes());
    valid_glb.extend_from_slice(&20u32.to_le_bytes());
    valid_glb.extend_from_slice(&[0u8; 8]);
    let glb_entry = ingest_asset_stream(
        &proj,
        ".knowledges",
        AssetCategory::Raws,
        "robot.glb",
        AssetIngestOptions {
            conflict_policy: ConflictPolicy::Reject,
            expected_sha256: None,
            quota_bytes: DEFAULT_WORKSPACE_QUOTA_BYTES,
        },
        std::io::Cursor::new(&valid_glb),
    )
    .unwrap();
    assert_eq!(glb_entry.mime_type, "model/gltf-binary");
    assert!(is_download_only_raw(AssetCategory::Raws, "robot.glb"));
    assert!(!proj.join(".knowledges/project-profile.md").exists());

    // Invalid GLB magic header and wrong version are rejected.
    let bad_glb_err = ingest_asset_stream(
        &proj,
        ".knowledges",
        AssetCategory::Raws,
        "bad.glb",
        AssetIngestOptions {
            conflict_policy: ConflictPolicy::Reject,
            expected_sha256: None,
            quota_bytes: DEFAULT_WORKSPACE_QUOTA_BYTES,
        },
        std::io::Cursor::new(b"NOT_GLB_DATA_1234"),
    )
    .unwrap_err();
    assert!(matches!(bad_glb_err, AssetError::InvalidAsset(_)));

    let mut glb_v1 = Vec::new();
    glb_v1.extend_from_slice(b"glTF");
    glb_v1.extend_from_slice(&1u32.to_le_bytes());
    glb_v1.extend_from_slice(&12u32.to_le_bytes());
    let glb_v1_err = ingest_asset_stream(
        &proj,
        ".knowledges",
        AssetCategory::Raws,
        "v1.glb",
        AssetIngestOptions {
            conflict_policy: ConflictPolicy::Reject,
            expected_sha256: None,
            quota_bytes: DEFAULT_WORKSPACE_QUOTA_BYTES,
        },
        std::io::Cursor::new(&glb_v1),
    )
    .unwrap_err();
    assert!(matches!(glb_v1_err, AssetError::InvalidAsset(_)));

    // 2. Hard-denied and malformed custom extensions are rejected.
    for bad in [
        "exe",
        ".sh",
        "js",
        "zip",
        "docm",
        "bad-ext",
        "toolongextension",
    ] {
        assert!(
            save_extra_raw_extensions(&proj, ".knowledges", &[bad.to_string()]).is_err(),
            "expected '{bad}' to be rejected"
        );
    }

    // 3. Operator-configured `.fbx` succeeds under `raws` as download-only `application/octet-stream`,
    //    is listed, and is rejected in non-`raws` categories.
    let saved = save_extra_raw_extensions(
        &proj,
        ".knowledges",
        &[".FBX".to_string(), "fbx".to_string(), "glb".to_string()],
    )
    .unwrap();
    assert_eq!(saved, vec!["fbx".to_string()]);
    assert!(!proj.join(".knowledges/project-profile.md").exists());

    let fbx_entry = ingest_asset_stream(
        &proj,
        ".knowledges",
        AssetCategory::Raws,
        "mesh.fbx",
        AssetIngestOptions {
            conflict_policy: ConflictPolicy::Reject,
            expected_sha256: None,
            quota_bytes: DEFAULT_WORKSPACE_QUOTA_BYTES,
        },
        std::io::Cursor::new(b"Kaydara FBX Binary"),
    )
    .unwrap();
    assert_eq!(fbx_entry.mime_type, "application/octet-stream");
    assert!(is_download_only_raw(AssetCategory::Raws, "mesh.fbx"));

    let wrong_cat = ingest_asset_stream(
        &proj,
        ".knowledges",
        AssetCategory::Images,
        "mesh.fbx",
        AssetIngestOptions {
            conflict_policy: ConflictPolicy::Reject,
            expected_sha256: None,
            quota_bytes: DEFAULT_WORKSPACE_QUOTA_BYTES,
        },
        std::io::Cursor::new(b"Kaydara FBX Binary"),
    )
    .unwrap_err();
    assert!(matches!(wrong_cat, AssetError::UnsupportedMediaType(_)));

    let (listed, _) = list_assets(
        &proj,
        ".knowledges",
        Some(AssetCategory::Raws),
        None,
        None,
        DEFAULT_WORKSPACE_QUOTA_BYTES,
    )
    .unwrap();
    assert_eq!(listed.len(), 2);

    mcp_studio_core::remove_temp_dir(&proj);
}
