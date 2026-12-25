//! Deterministic policy tests for the SRP-by-Default Enforcement Gate (`T-43.2` / `FR-18`).

use mcp_studio_ast_engine::{
    AstLanguage, FileSrpProfile, Position, Range, SymbolSrpProfile, analyze_file_srp,
};
use mcp_studio_core::capability::EffortEstimate;
use mcp_studio_core::profile::{
    GlobalUserProfile, ProjectProfile, build_compact_constitution_digest,
    parse_project_profile_markdown, render_project_profile_markdown,
};
use mcp_studio_core::srp::{
    DEFAULT_FILE_HARD_WARN_LINES, DEFAULT_FILE_LEGACY_RATCHET_DELTA_LINES,
    DEFAULT_FILE_SOFT_WARN_LINES, SrpGateConfig, SrpGateMode, SrpRule, SrpSeverity, SrpWaiver,
    SrpWaiverError, evaluate_file_size_advisory, evaluate_grab_bag_file, evaluate_multi_verb_scope,
    evaluate_near_duplicate, evaluate_same_name_duplicate, evaluate_symbol_ratchet,
    evaluate_ticket_blast_radius, validate_srp_waiver, validate_srp_waivers,
};

fn dummy_range() -> Range {
    Range {
        start_byte: 0,
        end_byte: 10,
        start: Position { row: 0, column: 0 },
        end: Position { row: 1, column: 0 },
    }
}

fn mk_sym(
    name: &str,
    cyclomatic: usize,
    nesting: usize,
    params: usize,
    bool_params: usize,
) -> SymbolSrpProfile {
    SymbolSrpProfile {
        name: name.to_string(),
        is_method: false,
        is_public: true,
        range: dummy_range(),
        meaningful_tokens: 40,
        statement_count: 8,
        cyclomatic_complexity: cyclomatic,
        max_nesting: nesting,
        param_count: params,
        bool_param_count: bool_params,
        is_pass_through_wrapper: false,
        exact_norm_hash: Some("hash".to_string()),
        shingle_sig: None,
    }
}

fn mk_file(prod_lines: usize, is_test_file: bool, is_gen_or_decl: bool) -> FileSrpProfile {
    FileSrpProfile {
        lang: AstLanguage::Rust,
        is_test_file,
        total_lines: prod_lines + 10,
        prod_non_test_lines: prod_lines,
        is_generated_or_declarative: is_gen_or_decl,
        skipped_small_symbols: 0,
        symbols: Vec::new(),
    }
}

#[test]
fn srp_gate_mode_and_config_validation() {
    assert_eq!(SrpGateMode::default(), SrpGateMode::Balanced);
    assert_eq!(SrpGateMode::parse("STRICT").unwrap(), SrpGateMode::Strict);
    assert!(SrpGateMode::parse("bogus").is_err());

    let cfg = SrpGateConfig::default();
    assert_eq!(cfg.file_soft_warn_lines, DEFAULT_FILE_SOFT_WARN_LINES);
    assert_eq!(cfg.file_hard_warn_lines, DEFAULT_FILE_HARD_WARN_LINES);
    assert_eq!(
        cfg.file_legacy_ratchet_delta_lines,
        DEFAULT_FILE_LEGACY_RATCHET_DELTA_LINES
    );
    assert!(cfg.validate().is_ok());
    assert!(cfg.severity_for(SrpRule::GodFunction).is_blocking());
    assert!(!cfg.severity_for(SrpRule::FlagParamGrowth).is_blocking());
    assert!(!cfg.severity_for(SrpRule::FileSizeAdvisory).is_blocking());

    let strict = SrpGateConfig {
        mode: SrpGateMode::Strict,
        ..SrpGateConfig::default()
    };
    assert!(strict.severity_for(SrpRule::FlagParamGrowth).is_blocking());
    assert!(
        strict
            .severity_for(SrpRule::TicketBlastRadius)
            .is_blocking()
    );
    assert!(!strict.severity_for(SrpRule::FileSizeAdvisory).is_blocking());

    let bad_soft = SrpGateConfig {
        file_soft_warn_lines: 1200,
        file_hard_warn_lines: 1000,
        ..SrpGateConfig::default()
    };
    assert!(bad_soft.validate().is_err());

    let bad_delta = SrpGateConfig {
        file_legacy_ratchet_delta_lines: 0,
        ..SrpGateConfig::default()
    };
    assert!(bad_delta.validate().is_err());

    let bad_glob = SrpGateConfig {
        file_size_exempt_globs: vec!["   ".to_string()],
        ..SrpGateConfig::default()
    };
    assert!(bad_glob.validate().is_err());
}

#[test]
fn grab_bag_file_rejects_plural_and_singular_generic_names() {
    let balanced = SrpGateConfig::default();
    let warn_cfg = SrpGateConfig {
        mode: SrpGateMode::Warn,
        ..SrpGateConfig::default()
    };
    let off_cfg = SrpGateConfig {
        mode: SrpGateMode::Off,
        ..SrpGateConfig::default()
    };

    for bad in [
        "src/utils.rs",
        "src/util.rs",
        "pkg/helpers.go",
        "pkg/helper.go",
        "lib/common.ts",
        "lib/misc.py",
        "web/shared.tsx",
    ] {
        let finding = evaluate_grab_bag_file(bad, &balanced)
            .unwrap_or_else(|| panic!("expected grab-bag rejection for {bad}"));
        assert_eq!(finding.rule, SrpRule::GrabBagFile);
        assert_eq!(finding.severity, SrpSeverity::Enforce);
        assert!(finding.severity.is_blocking());

        let warn_f = evaluate_grab_bag_file(bad, &warn_cfg).unwrap();
        assert_eq!(warn_f.severity, SrpSeverity::Warn);
        assert!(evaluate_grab_bag_file(bad, &off_cfg).is_none());
    }

    for ok in [
        "src/http_utils_test.rs",
        "src/auth/token_parser.rs",
        "src/ticket_helpers.rs",
        "pkg/retry_policy.go",
        "web/utils.test.ts",
    ] {
        assert!(
            evaluate_grab_bag_file(ok, &balanced).is_none(),
            "expected allowed path: {ok}"
        );
    }
}

#[test]
fn file_size_advisory_honors_thresholds_legacy_ratchet_and_exemptions() {
    let cfg = SrpGateConfig {
        file_size_exempt_globs: vec!["**/schemas/*.rs".into(), "assets/docs-*.js".into()],
        ..SrpGateConfig::default()
    };

    // New files
    assert!(
        evaluate_file_size_advisory("src/new.rs", None, &mk_file(600, false, false), &cfg)
            .is_none()
    );
    let soft =
        evaluate_file_size_advisory("src/new.rs", None, &mk_file(601, false, false), &cfg).unwrap();
    assert_eq!(soft.severity, SrpSeverity::Warn);
    assert!(!soft.severity.is_blocking());
    let hard = evaluate_file_size_advisory("src/new.rs", None, &mk_file(1001, false, false), &cfg)
        .unwrap();
    assert_eq!(hard.severity, SrpSeverity::HardWarn);
    assert!(!hard.severity.is_blocking());

    // Soft-warn legacy file (601..=1000)
    assert!(
        evaluate_file_size_advisory("src/mid.rs", Some(700), &mk_file(750, false, false), &cfg)
            .is_none()
    );
    let mid_grow =
        evaluate_file_size_advisory("src/mid.rs", Some(700), &mk_file(751, false, false), &cfg)
            .unwrap();
    assert_eq!(mid_grow.severity, SrpSeverity::Warn);
    let mid_cross =
        evaluate_file_size_advisory("src/mid.rs", Some(980), &mk_file(1005, false, false), &cfg)
            .unwrap();
    assert_eq!(mid_cross.severity, SrpSeverity::HardWarn);

    // Legacy file > 1000: bugfix <= +50 lines stays quiet; +51 emits HardWarn (still non-blocking).
    assert!(
        evaluate_file_size_advisory("src/big.rs", Some(1200), &mk_file(1250, false, false), &cfg)
            .is_none()
    );
    let big_grow =
        evaluate_file_size_advisory("src/big.rs", Some(1200), &mk_file(1251, false, false), &cfg)
            .unwrap();
    assert_eq!(big_grow.severity, SrpSeverity::HardWarn);
    assert!(!big_grow.severity.is_blocking());

    // Even in strict mode, file-size advisory is strictly non-blocking.
    let strict = SrpGateConfig {
        mode: SrpGateMode::Strict,
        ..cfg.clone()
    };
    let strict_big = evaluate_file_size_advisory(
        "src/big.rs",
        Some(1200),
        &mk_file(1300, false, false),
        &strict,
    )
    .unwrap();
    assert_eq!(strict_big.severity, SrpSeverity::HardWarn);
    assert!(!strict_big.severity.is_blocking());

    // Exemptions: test file, generated/declarative, glob match, mode Off.
    assert!(
        evaluate_file_size_advisory("src/tests.rs", None, &mk_file(2000, true, false), &cfg)
            .is_none()
    );
    assert!(
        evaluate_file_size_advisory("src/gen.rs", None, &mk_file(2000, false, true), &cfg)
            .is_none()
    );
    assert!(
        evaluate_file_size_advisory(
            "crates/server/src/mcp_guides/schemas/ticket.rs",
            None,
            &mk_file(2000, false, false),
            &cfg
        )
        .is_none()
    );
    assert!(
        evaluate_file_size_advisory(
            "assets/docs-id.js",
            None,
            &mk_file(2000, false, false),
            &cfg
        )
        .is_none()
    );
    let off = SrpGateConfig {
        mode: SrpGateMode::Off,
        ..cfg
    };
    assert!(
        evaluate_file_size_advisory("src/huge.rs", None, &mk_file(2000, false, false), &off)
            .is_none()
    );
}

#[test]
fn symbol_ratchet_god_function_flags_and_wrapper() {
    let balanced = SrpGateConfig::default();
    let strict = SrpGateConfig {
        mode: SrpGateMode::Strict,
        ..SrpGateConfig::default()
    };

    // New god function enforced in balanced.
    let god = mk_sym("mega", 16, 5, 3, 0);
    let new_god = evaluate_symbol_ratchet(None, &god, &balanced);
    assert_eq!(new_god.len(), 1);
    assert_eq!(new_god[0].rule, SrpRule::GodFunction);
    assert_eq!(new_god[0].severity, SrpSeverity::Enforce);

    // Existing complex function unchanged -> allowed (brownfield ratchet).
    let god_same = mk_sym("mega", 16, 5, 3, 0);
    assert!(evaluate_symbol_ratchet(Some(&god), &god_same, &balanced).is_empty());

    // Existing complex function regresses -> rejected.
    let god_worse = mk_sym("mega", 17, 5, 3, 0);
    let regressed = evaluate_symbol_ratchet(Some(&god), &god_worse, &balanced);
    assert_eq!(regressed.len(), 1);
    assert_eq!(regressed[0].rule, SrpRule::GodFunction);

    // Flag parameter growth: warn in balanced, enforce in strict.
    let prev_flag = mk_sym("query", 4, 1, 3, 1);
    let next_flag = mk_sym("query", 4, 1, 4, 2);
    let f_bal = evaluate_symbol_ratchet(Some(&prev_flag), &next_flag, &balanced);
    assert_eq!(f_bal[0].rule, SrpRule::FlagParamGrowth);
    assert_eq!(f_bal[0].severity, SrpSeverity::Warn);
    let f_str = evaluate_symbol_ratchet(Some(&prev_flag), &next_flag, &strict);
    assert_eq!(f_str[0].severity, SrpSeverity::Enforce);

    // New pass-through wrapper warns; existing wrapper does not.
    let mut wrap = mk_sym("proxy_call", 1, 0, 1, 0);
    wrap.is_pass_through_wrapper = true;
    let w_new = evaluate_symbol_ratchet(None, &wrap, &balanced);
    assert_eq!(w_new.len(), 1);
    assert_eq!(w_new[0].rule, SrpRule::PassThroughWrapper);
    assert_eq!(w_new[0].severity, SrpSeverity::Warn);
    assert!(evaluate_symbol_ratchet(Some(&wrap), &wrap, &balanced).is_empty());
}

#[test]
fn same_name_and_near_duplicate_detection() {
    let cfg = SrpGateConfig::default();

    let fn_sym = mk_sym("normalize_key", 2, 1, 1, 0);
    let dup = evaluate_same_name_duplicate(
        &fn_sym,
        "src/b.rs",
        &["src/b.rs".into(), "src/a.rs".into(), "src/c_test.rs".into()],
        &cfg,
    )
    .unwrap();
    assert_eq!(dup.rule, SrpRule::SameNameDuplicate);
    assert_eq!(dup.severity, SrpSeverity::Enforce);
    assert!(dup.message.contains("src/a.rs"));
    assert!(!dup.message.contains("src/c_test.rs"));

    // Allowlisted names (including repository CRUD conventions) and methods are exempt.
    for name in ["parse", "get", "list", "create", "update", "delete"] {
        let allowed = mk_sym(name, 2, 1, 1, 0);
        assert!(
            evaluate_same_name_duplicate(&allowed, "src/b.rs", &["src/a.rs".into()], &cfg)
                .is_none(),
            "expected '{name}' to be allowlisted"
        );
    }
    let mut method = mk_sym("normalize_key", 2, 1, 1, 0);
    method.is_method = true;
    assert!(
        evaluate_same_name_duplicate(&method, "src/b.rs", &["src/a.rs".into()], &cfg).is_none()
    );

    // Near-duplicate uses ast-engine SimHash 128-bit signatures.
    let src = r#"
fn process_a(price: i64, qty: i64, tax: i64, discount: i64) -> i64 {
    let subtotal = price * qty;
    let discounted = apply_discount(subtotal, discount);
    let taxed = add_tax(discounted, tax);
    let rounded = round_currency(taxed, 2);
    let capped = clamp_value(rounded, 0, 50000);
    let shipping = estimate_shipping(capped, qty);
    let total = capped + shipping;
    let verified = validate_limit(total, 100000);
    if !verified {
        return record_rejection("limit", total);
    }
    let receipt = format_receipt(total, qty);
    let audit_id = write_audit_entry("order", receipt);
    emit_metric("orders.processed", audit_id);
    finalize_order(total, audit_id)
}
fn process_b(price: i64, qty: i64, tax: i64, discount: i64) -> i64 {
    let subtotal = price * qty;
    let discounted = apply_discount(subtotal, discount);
    let taxed = add_tax(discounted, tax);
    let rounded = round_currency(taxed, 2);
    let capped = clamp_value(rounded, 0, 50000);
    let shipping = estimate_shipping(capped, qty);
    let total = capped + shipping;
    let verified = validate_limit(total, 100000);
    if !verified {
        return record_rejection("limit", total);
    }
    let receipt = format_receipt(total, qty);
    let audit_id = write_audit_entry("order", receipt);
    emit_metric("orders.processed", audit_id);
    trace_order_note("extra_step");
    finalize_order(total, audit_id)
}
"#;
    let prof = analyze_file_srp(src, "src/orders.rs").unwrap().unwrap();
    let s_a = &prof.symbols[0];
    let s_b = &prof.symbols[1];
    let sig_b = s_b.shingle_sig.as_ref().unwrap();
    let near = evaluate_near_duplicate(
        s_a,
        "src/orders.rs",
        &[("src/other.rs", "process_b", sig_b)],
        &cfg,
    )
    .unwrap();
    assert_eq!(near.rule, SrpRule::NearDuplicate);
    assert_eq!(near.severity, SrpSeverity::Warn);
}

#[test]
fn blast_radius_effort_l_advisory_and_multi_verb_scope() {
    let balanced = SrpGateConfig::default();
    let strict = SrpGateConfig {
        mode: SrpGateMode::Strict,
        ..SrpGateConfig::default()
    };

    assert!(evaluate_ticket_blast_radius(EffortEstimate::Xs, 2, &strict).is_none());
    assert_eq!(
        evaluate_ticket_blast_radius(EffortEstimate::Xs, 3, &balanced)
            .unwrap()
            .severity,
        SrpSeverity::Warn
    );
    assert_eq!(
        evaluate_ticket_blast_radius(EffortEstimate::S, 5, &strict)
            .unwrap()
            .severity,
        SrpSeverity::Enforce
    );
    assert_eq!(
        evaluate_ticket_blast_radius(EffortEstimate::M, 9, &strict)
            .unwrap()
            .severity,
        SrpSeverity::Enforce
    );

    // EffortEstimate::L has no numeric hard cap and only emits advisory Warn above 8 files.
    assert!(evaluate_ticket_blast_radius(EffortEstimate::L, 8, &strict).is_none());
    let l_adv = evaluate_ticket_blast_radius(EffortEstimate::L, 14, &strict).unwrap();
    assert_eq!(l_adv.severity, SrpSeverity::Warn);
    assert!(!l_adv.severity.is_blocking());
    assert!(l_adv.message.contains("no numeric hard cap"));

    // Multi-verb scope: single verb with "and" stays clean; EN/ID multi-verb warns.
    assert!(evaluate_multi_verb_scope("Validate host and origin headers", "", &balanced).is_none());
    assert!(
        evaluate_multi_verb_scope("Add auth middleware and refactor billing", "", &balanced)
            .is_some()
    );
    assert!(
        evaluate_multi_verb_scope(
            "Tambah autentikasi dan perbaiki migrasi schema",
            "",
            &balanced
        )
        .is_some()
    );
}

#[test]
fn waiver_validator_enforces_specificity_blocks_global_bypass_and_quota() {
    let balanced = SrpGateConfig::default();
    let strict = SrpGateConfig {
        mode: SrpGateMode::Strict,
        ..SrpGateConfig::default()
    };

    assert!(matches!(
        validate_srp_waiver(&SrpWaiver {
            rule: "skip_srp_gate".into(),
            target_symbol: "foo".into(),
            reason: "mirrors wire protocol frame header encoding per RFC-7540".into(),
        }),
        Err(SrpWaiverError::GlobalBypassForbidden(_))
    ));
    assert!(matches!(
        validate_srp_waiver(&SrpWaiver {
            rule: "srp_exact_duplicate".into(),
            target_symbol: "*".into(),
            reason: "mirrors wire protocol frame header encoding per RFC-7540".into(),
        }),
        Err(SrpWaiverError::GlobalBypassForbidden(_))
    ));
    assert!(matches!(
        validate_srp_waiver(&SrpWaiver {
            rule: "srp_exact_duplicate".into(),
            target_symbol: "foo".into(),
            reason: "cleanup".into(),
        }),
        Err(SrpWaiverError::ReasonTooShort { .. })
    ));
    assert!(matches!(
        validate_srp_waiver(&SrpWaiver {
            rule: "srp_god_function".into(),
            target_symbol: "dispatch".into(),
            reason: "refactor saja biar rapi".into(),
        }),
        Err(SrpWaiverError::ReasonTooVague { .. })
    ));

    let valid = SrpWaiver {
        rule: "srp_exact_duplicate".into(),
        target_symbol: "encode_frame".into(),
        reason: "mirrors HTTP/2 binary header layout without shared crate dependency".into(),
    };
    let ok_bal = validate_srp_waivers(&[valid.clone(), valid.clone()], 0, &balanced).unwrap();
    assert_eq!(ok_bal.approved.len(), 2);
    assert!(!ok_bal.requires_lead_approval);

    assert!(matches!(
        validate_srp_waivers(std::slice::from_ref(&valid), 2, &balanced),
        Err(SrpWaiverError::QuotaExceeded {
            requested: 3,
            max: 2
        })
    ));

    let ok_strict = validate_srp_waivers(&[valid], 0, &strict).unwrap();
    assert!(ok_strict.requires_lead_approval);
}

#[test]
fn project_profile_srp_fields_backward_compat_and_digest() {
    let legacy_md = concat!(
        "---\n",
        "project_type: \"backend_service\"\n",
        "phase: \"dev\"\n",
        "stack_familiarity: \"senior\"\n",
        "principles: [\"KISS\",\"SRP\"]\n",
        "audit_cadence: \"per_feature\"\n",
        "audit_every_n: 5\n",
        "audit_skills_source: \"https://github.com/rachmanzz/skills\"\n",
        "audit_skills: []\n",
        "dod_preset: \"strict_dev\"\n",
        "dod_items: [\"Tests pass\"]\n",
        "vision: \"MCP server\"\n",
        "v1_target: \"Core\"\n",
        "future_potential: \"More\"\n",
        "hard_constraints: []\n",
        "non_goals: []\n",
        "project_constraints: []\n",
        "updated_at: 100\n",
        "---\n",
    );
    let legacy = parse_project_profile_markdown(legacy_md).unwrap();
    assert_eq!(legacy.srp_gate_mode, SrpGateMode::Balanced);
    assert_eq!(legacy.srp_file_soft_warn_lines, None);
    assert_eq!(legacy.srp_file_hard_warn_lines, None);
    assert_eq!(legacy.srp_file_legacy_ratchet_delta_lines, None);
    assert!(legacy.srp_file_size_exempt_globs.is_empty());

    let custom = ProjectProfile {
        srp_gate_mode: SrpGateMode::Strict,
        srp_file_soft_warn_lines: Some(500),
        srp_file_hard_warn_lines: Some(850),
        srp_file_legacy_ratchet_delta_lines: Some(30),
        srp_file_size_exempt_globs: vec!["**/schemas/*".into()],
        ..legacy
    };
    let rendered = render_project_profile_markdown(&custom);
    let reparsed = parse_project_profile_markdown(&rendered).unwrap();
    assert_eq!(reparsed, custom);
    assert_eq!(reparsed.effective_srp_config().file_soft_warn_lines, 500);

    let digest = build_compact_constitution_digest(
        Some(&GlobalUserProfile::default()),
        Some(&custom),
        false,
    );
    assert!(digest.contains("srp=strict"), "{digest}");
    assert!(digest.len() < 800, "digest too long: {}", digest.len());

    // T-43.7: default file_size_exempt_globs includes `**/mcp_guides/schemas/*.rs`.
    let defaults = SrpGateConfig::default();
    assert!(
        defaults.is_path_size_exempt("crates/server/src/mcp_guides/schemas/editor_symbol.rs"),
        "default exempt globs must cover mcp_guides/schemas/*.rs"
    );
    assert!(
        ProjectProfile::default()
            .effective_srp_config()
            .is_path_size_exempt("crates/server/src/mcp_guides/schemas/ticket_dispute.rs")
    );
    assert!(
        reparsed
            .effective_srp_config()
            .is_path_size_exempt("crates/server/src/mcp_guides/schemas/editor_symbol.rs")
    );
}
