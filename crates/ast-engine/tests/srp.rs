//! Multi-language SRP analyzer, 2-tier AST fingerprint, non-test LOC, and wrapper tests
//! (`T-43.1` / `FR-18`).

use mcp_studio_ast_engine::{
    AstLanguage, DEFAULT_MIN_MEANINGFUL_TOKENS, DEFAULT_MIN_STATEMENT_COUNT,
    DEFAULT_SHINGLE_NGRAM_SIZE, SymbolSrpProfile, analyze_file_srp, analyze_file_srp_in,
    is_test_file_path, shingle_similarity,
};

fn sym<'a>(symbols: &'a [SymbolSrpProfile], name: &str) -> &'a SymbolSrpProfile {
    symbols.iter().find(|s| s.name == name).unwrap_or_else(|| {
        let names: Vec<&str> = symbols.iter().map(|s| s.name.as_str()).collect();
        panic!("symbol '{name}' not found; available: {names:?}")
    })
}

struct HashFixture<'a> {
    lang_label: &'a str,
    path: &'a str,
    original: (&'a str, &'a str),
    renamed: (&'a str, &'a str),
    changed_op: (&'a str, &'a str),
    changed_callee: (&'a str, &'a str),
}

fn assert_exact_hash_behavior(fx: HashFixture<'_>) {
    let HashFixture {
        lang_label,
        path,
        original: (fn_a, original),
        renamed: (fn_b, renamed),
        changed_op: (fn_c, changed_op),
        changed_callee: (fn_d, changed_callee),
    } = fx;
    let p_orig = analyze_file_srp(original, path).unwrap().unwrap();
    let p_ren = analyze_file_srp(renamed, path).unwrap().unwrap();
    let p_op = analyze_file_srp(changed_op, path).unwrap().unwrap();
    let p_cal = analyze_file_srp(changed_callee, path).unwrap().unwrap();

    let s_orig = sym(&p_orig.symbols, fn_a);
    let s_ren = sym(&p_ren.symbols, fn_b);
    let s_op = sym(&p_op.symbols, fn_c);
    let s_cal = sym(&p_cal.symbols, fn_d);

    assert!(
        s_orig.meaningful_tokens >= DEFAULT_MIN_MEANINGFUL_TOKENS,
        "{lang_label}: expected >= {DEFAULT_MIN_MEANINGFUL_TOKENS} tokens, got {}",
        s_orig.meaningful_tokens
    );
    assert!(
        s_orig.statement_count >= DEFAULT_MIN_STATEMENT_COUNT,
        "{lang_label}: expected >= {DEFAULT_MIN_STATEMENT_COUNT} statements, got {}",
        s_orig.statement_count
    );
    let h_orig = s_orig
        .exact_norm_hash
        .as_deref()
        .unwrap_or_else(|| panic!("{lang_label}: missing exact_norm_hash for {fn_a}"));
    let h_ren = s_ren
        .exact_norm_hash
        .as_deref()
        .unwrap_or_else(|| panic!("{lang_label}: missing exact_norm_hash for {fn_b}"));
    let h_op = s_op
        .exact_norm_hash
        .as_deref()
        .unwrap_or_else(|| panic!("{lang_label}: missing exact_norm_hash for {fn_c}"));
    let h_cal = s_cal
        .exact_norm_hash
        .as_deref()
        .unwrap_or_else(|| panic!("{lang_label}: missing exact_norm_hash for {fn_d}"));

    assert_eq!(
        h_orig, h_ren,
        "{lang_label}: renamed params/locals + comment/whitespace changes must keep exact_norm_hash"
    );
    assert_ne!(
        h_orig, h_op,
        "{lang_label}: operator change must produce a different exact_norm_hash"
    );
    assert_ne!(
        h_orig, h_cal,
        "{lang_label}: callee change must produce a different exact_norm_hash"
    );

    let sig_orig = s_orig.shingle_sig.expect("original shingle_sig");
    let sig_ren = s_ren.shingle_sig.expect("renamed shingle_sig");
    assert_eq!(
        shingle_similarity(&sig_orig, &sig_ren),
        1.0,
        "{lang_label}: identical normalized body must have similarity 1.0"
    );
}

#[test]
fn defaults_and_unsupported_extension() {
    assert_eq!(DEFAULT_MIN_MEANINGFUL_TOKENS, 25);
    assert_eq!(DEFAULT_MIN_STATEMENT_COUNT, 5);
    assert_eq!(DEFAULT_SHINGLE_NGRAM_SIZE, 5);
    assert_eq!(analyze_file_srp("# Readme\n", "README.md").unwrap(), None);
}

#[test]
fn exact_norm_hash_across_six_languages() {
    // 1. Rust
    assert_exact_hash_behavior(HashFixture {
        lang_label: "Rust",
        path: "src/billing.rs",
        original: (
            "compute_total",
            r#"
fn compute_total(price: i64, qty: i64, tax: i64) -> i64 {
    let base = price * qty;
    let adjusted = apply_discount(base, 10);
    let taxed = adjusted + tax;
    let capped = clamp_value(taxed, 0, 1000);
    if capped > 500 {
        return record_audit("high", capped);
    }
    record_audit("low", capped)
}
"#,
        ),
        renamed: (
            "calc_sum",
            r#"
fn calc_sum(unit_cost: i64, count: i64, fee: i64) -> i64 {
    // Renamed locals and adjusted spacing/comments.
    let sub = unit_cost * count;
    let after = apply_discount(sub, 99);
    /* different string & numeric literals normalize identically */
    let gross = after + fee;
    let final_val = clamp_value(gross, 5, 9999);
    if final_val > 250 {
        return record_audit("over", final_val);
    }
    record_audit("under", final_val)
}
"#,
        ),
        changed_op: (
            "compute_total_sub",
            r#"
fn compute_total_sub(price: i64, qty: i64, tax: i64) -> i64 {
    let base = price * qty;
    let adjusted = apply_discount(base, 10);
    let taxed = adjusted - tax;
    let capped = clamp_value(taxed, 0, 1000);
    if capped > 500 {
        return record_audit("high", capped);
    }
    record_audit("low", capped)
}
"#,
        ),
        changed_callee: (
            "compute_total_alt",
            r#"
fn compute_total_alt(price: i64, qty: i64, tax: i64) -> i64 {
    let base = price * qty;
    let adjusted = apply_coupon(base, 10);
    let taxed = adjusted + tax;
    let capped = clamp_value(taxed, 0, 1000);
    if capped > 500 {
        return record_audit("high", capped);
    }
    record_audit("low", capped)
}
"#,
        ),
    });

    // 2. TypeScript
    assert_exact_hash_behavior(HashFixture {
        lang_label: "TypeScript",
        path: "web/billing.ts",
        original: (
            "computeTotal",
            r#"
export function computeTotal(price: number, qty: number, tax: number): number {
    const base = price * qty;
    const adjusted = applyDiscount(base, 10);
    const taxed = adjusted + tax;
    const capped = clampValue(taxed, 0, 1000);
    if (capped > 500) {
        return recordAudit("high", capped);
    }
    return recordAudit("low", capped);
}
"#,
        ),
        renamed: (
            "calcSum",
            r#"
export function calcSum(unitCost: number, count: number, fee: number): number {
    // comment ignored
    const sub = unitCost * count;
    const after = applyDiscount(sub, 42);
    const gross = after + fee;
    const bounded = clampValue(gross, 1, 5000);
    if (bounded > 200) {
        return recordAudit("big", bounded);
    }
    return recordAudit("small", bounded);
}
"#,
        ),
        changed_op: (
            "computeTotalSub",
            r#"
export function computeTotalSub(price: number, qty: number, tax: number): number {
    const base = price * qty;
    const adjusted = applyDiscount(base, 10);
    const taxed = adjusted - tax;
    const capped = clampValue(taxed, 0, 1000);
    if (capped > 500) {
        return recordAudit("high", capped);
    }
    return recordAudit("low", capped);
}
"#,
        ),
        changed_callee: (
            "computeTotalAlt",
            r#"
export function computeTotalAlt(price: number, qty: number, tax: number): number {
    const base = price * qty;
    const adjusted = applyCoupon(base, 10);
    const taxed = adjusted + tax;
    const capped = clampValue(taxed, 0, 1000);
    if (capped > 500) {
        return recordAudit("high", capped);
    }
    return recordAudit("low", capped);
}
"#,
        ),
    });

    // 3. JavaScript
    assert_exact_hash_behavior(HashFixture {
        lang_label: "JavaScript",
        path: "web/billing.js",
        original: (
            "computeTotal",
            r#"
function computeTotal(price, qty, tax) {
    const base = price * qty;
    const adjusted = applyDiscount(base, 10);
    const taxed = adjusted + tax;
    const capped = clampValue(taxed, 0, 1000);
    if (capped > 500) {
        return recordAudit("high", capped);
    }
    return recordAudit("low", capped);
}
"#,
        ),
        renamed: (
            "calcSum",
            r#"
function calcSum(unitCost, count, fee) {
    const sub = unitCost * count;
    const after = applyDiscount(sub, 99);
    /* block comment */
    const gross = after + fee;
    const bounded = clampValue(gross, 2, 2000);
    if (bounded > 100) {
        return recordAudit("over", bounded);
    }
    return recordAudit("under", bounded);
}
"#,
        ),
        changed_op: (
            "computeTotalSub",
            r#"
function computeTotalSub(price, qty, tax) {
    const base = price * qty;
    const adjusted = applyDiscount(base, 10);
    const taxed = adjusted - tax;
    const capped = clampValue(taxed, 0, 1000);
    if (capped > 500) {
        return recordAudit("high", capped);
    }
    return recordAudit("low", capped);
}
"#,
        ),
        changed_callee: (
            "computeTotalAlt",
            r#"
function computeTotalAlt(price, qty, tax) {
    const base = price * qty;
    const adjusted = applyCoupon(base, 10);
    const taxed = adjusted + tax;
    const capped = clampValue(taxed, 0, 1000);
    if (capped > 500) {
        return recordAudit("high", capped);
    }
    return recordAudit("low", capped);
}
"#,
        ),
    });

    // 4. Python
    assert_exact_hash_behavior(HashFixture {
        lang_label: "Python",
        path: "scripts/billing.py",
        original: (
            "compute_total",
            r#"
def compute_total(price: int, qty: int, tax: int) -> int:
    """Compute final total."""
    base = price * qty
    adjusted = apply_discount(base, 10)
    taxed = adjusted + tax
    capped = clamp_value(taxed, 0, 1000)
    if capped > 500:
        return record_audit("high", capped)
    return record_audit("low", capped)
"#,
        ),
        renamed: (
            "calc_sum",
            r#"
def calc_sum(unit_cost: int, count: int, fee: int) -> int:
    # Different comment and whitespace
    sub = unit_cost * count
    after = apply_discount(sub, 55)
    gross = after + fee
    bounded = clamp_value(gross, 3, 4000)
    if bounded > 250:
        return record_audit("over", bounded)
    return record_audit("under", bounded)
"#,
        ),
        changed_op: (
            "compute_total_sub",
            r#"
def compute_total_sub(price: int, qty: int, tax: int) -> int:
    base = price * qty
    adjusted = apply_discount(base, 10)
    taxed = adjusted - tax
    capped = clamp_value(taxed, 0, 1000)
    if capped > 500:
        return record_audit("high", capped)
    return record_audit("low", capped)
"#,
        ),
        changed_callee: (
            "compute_total_alt",
            r#"
def compute_total_alt(price: int, qty: int, tax: int) -> int:
    base = price * qty
    adjusted = apply_coupon(base, 10)
    taxed = adjusted + tax
    capped = clamp_value(taxed, 0, 1000)
    if capped > 500:
        return record_audit("high", capped)
    return record_audit("low", capped)
"#,
        ),
    });

    // 5. Go
    assert_exact_hash_behavior(HashFixture {
        lang_label: "Go",
        path: "pkg/billing.go",
        original: (
            "ComputeTotal",
            r#"
package billing

func ComputeTotal(price int, qty int, tax int) int {
    base := price * qty
    adjusted := applyDiscount(base, 10)
    taxed := adjusted + tax
    capped := clampValue(taxed, 0, 1000)
    if capped > 500 {
        return recordAudit("high", capped)
    }
    return recordAudit("low", capped)
}
"#,
        ),
        renamed: (
            "CalcSum",
            r#"
package billing

func CalcSum(unitCost int, count int, fee int) int {
    // renamed locals
    sub := unitCost * count
    after := applyDiscount(sub, 77)
    gross := after + fee
    bounded := clampValue(gross, 4, 8000)
    if bounded > 250 {
        return recordAudit("over", bounded)
    }
    return recordAudit("under", bounded)
}
"#,
        ),
        changed_op: (
            "ComputeTotalSub",
            r#"
package billing

func ComputeTotalSub(price int, qty int, tax int) int {
    base := price * qty
    adjusted := applyDiscount(base, 10)
    taxed := adjusted - tax
    capped := clampValue(taxed, 0, 1000)
    if capped > 500 {
        return recordAudit("high", capped)
    }
    return recordAudit("low", capped)
}
"#,
        ),
        changed_callee: (
            "ComputeTotalAlt",
            r#"
package billing

func ComputeTotalAlt(price int, qty int, tax int) int {
    base := price * qty
    adjusted := applyCoupon(base, 10)
    taxed := adjusted + tax
    capped := clampValue(taxed, 0, 1000)
    if capped > 500 {
        return recordAudit("high", capped)
    }
    return recordAudit("low", capped)
}
"#,
        ),
    });

    // 6. GDScript
    assert_exact_hash_behavior(HashFixture {
        lang_label: "GDScript",
        path: "scripts/billing.gd",
        original: (
            "compute_total",
            r#"
func compute_total(price: int, qty: int, tax: int) -> int:
	var base = price * qty
	var adjusted = apply_discount(base, 10)
	var taxed = adjusted + tax
	var capped = clamp_value(taxed, 0, 1000)
	if capped > 500:
		return record_audit("high", capped)
	return record_audit("low", capped)
"#,
        ),
        renamed: (
            "calc_sum",
            r#"
func calc_sum(unit_cost: int, count: int, fee: int) -> int:
	# renamed vars and literals
	var sub = unit_cost * count
	var after = apply_discount(sub, 88)
	var gross = after + fee
	var bounded = clamp_value(gross, 2, 3000)
	if bounded > 250:
		return record_audit("over", bounded)
	return record_audit("under", bounded)
"#,
        ),
        changed_op: (
            "compute_total_sub",
            r#"
func compute_total_sub(price: int, qty: int, tax: int) -> int:
	var base = price * qty
	var adjusted = apply_discount(base, 10)
	var taxed = adjusted - tax
	var capped = clamp_value(taxed, 0, 1000)
	if capped > 500:
		return record_audit("high", capped)
	return record_audit("low", capped)
"#,
        ),
        changed_callee: (
            "compute_total_alt",
            r#"
func compute_total_alt(price: int, qty: int, tax: int) -> int:
	var base = price * qty
	var adjusted = apply_coupon(base, 10)
	var taxed = adjusted + tax
	var capped = clamp_value(taxed, 0, 1000)
	if capped > 500:
		return record_audit("high", capped)
	return record_audit("low", capped)
"#,
        ),
    });
}

#[test]
fn tsx_component_function_is_analyzed() {
    let src = r#"
export function PriceCard(price: number, qty: number, tax: number) {
    const base = price * qty;
    const adjusted = applyDiscount(base, 10);
    const taxed = adjusted + tax;
    const capped = clampValue(taxed, 0, 1000);
    return <span className="price">{capped}</span>;
}
"#;
    let prof = analyze_file_srp(src, "web/PriceCard.tsx").unwrap().unwrap();
    assert_eq!(prof.lang, AstLanguage::Tsx);
    let card = sym(&prof.symbols, "PriceCard");
    assert!(card.exact_norm_hash.is_some());
    assert!(card.shingle_sig.is_some());
}

#[test]
fn simhash_128_near_duplicate_vs_unrelated() {
    let src = r#"
fn process_order(price: i64, qty: i64, tax: i64, discount: i64) -> i64 {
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

fn process_order_near(price: i64, qty: i64, tax: i64, discount: i64) -> i64 {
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

fn parse_config_frame(raw: &[u8], offset: usize, max_len: usize) -> Result<Vec<u8>, String> {
    if raw.len() < offset {
        return Err("short buffer".to_string());
    }
    let slice = &raw[offset..];
    let mut out = Vec::with_capacity(max_len);
    for byte in slice.iter().take(max_len) {
        if *byte == 0x0a {
            break;
        }
        out.push(byte ^ 0x55);
    }
    if out.is_empty() {
        return Err("empty frame".to_string());
    }
    out.reverse();
    Ok(out)
}
"#;
    let prof = analyze_file_srp(src, "src/orders.rs").unwrap().unwrap();
    let s_base = sym(&prof.symbols, "process_order");
    let s_near = sym(&prof.symbols, "process_order_near");
    let s_diff = sym(&prof.symbols, "parse_config_frame");

    let sig_base = s_base.shingle_sig.expect("base shingle_sig");
    let sig_near = s_near.shingle_sig.expect("near shingle_sig");
    let sig_diff = s_diff.shingle_sig.expect("diff shingle_sig");

    let near_sim = shingle_similarity(&sig_base, &sig_near);
    let diff_sim = shingle_similarity(&sig_base, &sig_diff);

    assert_ne!(s_base.exact_norm_hash, s_near.exact_norm_hash);
    assert!(
        near_sim >= 0.85,
        "expected near-duplicate similarity >= 0.85, got {near_sim:.4}"
    );
    assert!(
        diff_sim < 0.70,
        "expected unrelated function similarity < 0.70, got {diff_sim:.4}"
    );
}

#[test]
fn test_file_detection_and_exclusions() {
    for test_path in [
        "crates/core/src/tests.rs",
        "crates/core/src/foo_test.rs",
        "crates/core/tests/integration.rs",
        "pkg/service_test.go",
        "web/app.test.ts",
        "web/card.spec.tsx",
        "web/__tests__/util.js",
        "scripts/test_sync.py",
        "scripts/sync_test.py",
        "scenes/player_test.gd",
    ] {
        assert!(
            is_test_file_path(test_path),
            "expected test path: {test_path}"
        );
    }
    for prod_path in [
        "crates/core/src/lib.rs",
        "crates/core/src/contest.rs",
        "pkg/service.go",
        "web/app.ts",
        "scripts/sync.py",
        "scenes/player.gd",
    ] {
        assert!(
            !is_test_file_path(prod_path),
            "expected prod path: {prod_path}"
        );
    }

    // Test files skip symbol extraction and report prod_non_test_lines = 0.
    let go_test = "package p\nimport \"testing\"\nfunc TestX(t *testing.T) { t.Fatal(\"x\") }\n";
    let go_prof = analyze_file_srp(go_test, "pkg/x_test.go").unwrap().unwrap();
    assert!(go_prof.is_test_file);
    assert_eq!(go_prof.prod_non_test_lines, 0);
    assert!(go_prof.symbols.is_empty());

    let ts_test = "export function helper(a: number) { return a + 1; }\n";
    let ts_prof = analyze_file_srp(ts_test, "web/x.test.ts").unwrap().unwrap();
    assert!(ts_prof.is_test_file);
    assert_eq!(ts_prof.prod_non_test_lines, 0);
    assert!(ts_prof.symbols.is_empty());

    // Rust: skip #[cfg(test)], #[test], #[tokio::test], #[cfg(all(unix, test))], trait impls;
    // keep #[cfg(not(test))] and inherent impl methods; mark small getter as skipped_small_symbols.
    let rs_src = r#"
use std::fmt;

pub struct Widget {
    value: i32,
}

impl Default for Widget {
    fn default() -> Self {
        Self { value: 0 }
    }
}

impl fmt::Display for Widget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.value)
    }
}

impl Widget {
    pub fn get_value(&self) -> i32 {
        self.value
    }
}

#[cfg(not(test))]
pub fn prod_only(x: i32) -> i32 {
    x + 1
}

#[test]
fn unit_check() {
    let a = 1;
    let b = a + 2;
    assert_eq!(b, 3);
}

#[tokio::test]
async fn async_unit_check() {
    assert_eq!(2 + 2, 4);
}

#[cfg(all(unix, test))]
fn unix_test_helper() {
    assert!(true);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_only_helper() {
        let w = Widget { value: 1 };
        assert_eq!(w.get_value(), 1);
    }
}
"#;
    let rs_prof = analyze_file_srp(rs_src, "src/widget.rs").unwrap().unwrap();
    let names: Vec<&str> = rs_prof.symbols.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(names, vec!["Widget::get_value", "prod_only"]);
    let getter = sym(&rs_prof.symbols, "Widget::get_value");
    assert_eq!(getter.exact_norm_hash, None);
    assert_eq!(getter.shingle_sig, None);
    assert_eq!(rs_prof.skipped_small_symbols, 2);

    // Python: skip standard dunders while keeping regular methods.
    let py_src = r#"
class Item:
    def __repr__(self) -> str:
        return "item"

    def __eq__(self, other: object) -> bool:
        return self is other

    def __hash__(self) -> int:
        return 1

    def label(self) -> str:
        return "ok"
"#;
    let py_prof = analyze_file_srp(py_src, "app/item.py").unwrap().unwrap();
    let py_names: Vec<&str> = py_prof.symbols.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(py_names, vec!["Item::label"]);
}

#[test]
fn prod_non_test_lines_and_generated_or_declarative() {
    // Rust comments, blank lines, and #[cfg(test)] module are excluded from prod_non_test_lines.
    let rs_src = concat!(
        "// top comment\n",
        "\n",
        "/* block\n",
        "   comment */\n",
        "pub fn alpha(x: i32) -> i32 {\n",
        "    x + 1\n",
        "}\n",
        "\n",
        "#[cfg(test)]\n",
        "mod tests {\n",
        "    fn check() {}\n",
        "}\n",
    );
    let rs_prof = analyze_file_srp(rs_src, "src/alpha.rs").unwrap().unwrap();
    assert_eq!(rs_prof.total_lines, 12);
    assert_eq!(rs_prof.prod_non_test_lines, 3);
    assert!(!rs_prof.is_generated_or_declarative);

    // Python docstrings and comments are excluded from prod_non_test_lines.
    let py_src = concat!(
        "\"\"\"Module doc.\n",
        "More doc.\n",
        "\"\"\"\n",
        "# comment\n",
        "\n",
        "def run(x: int) -> int:\n",
        "    \"\"\"Function doc.\"\"\"\n",
        "    return x + 1\n",
    );
    let py_prof = analyze_file_srp(py_src, "app/run.py").unwrap().unwrap();
    assert_eq!(py_prof.total_lines, 8);
    assert_eq!(py_prof.prod_non_test_lines, 2);

    // Generated headers mark files as generated/declarative.
    let gen_rs = "// @generated by codegen\npub fn make() -> i32 { 1 }\n";
    let gen_prof = analyze_file_srp(gen_rs, "src/gen.rs").unwrap().unwrap();
    assert!(gen_prof.is_generated_or_declarative);

    let dnt_go = "// Code generated by sqlc. DO NOT EDIT.\npackage db\nfunc Query() {}\n";
    let dnt_prof = analyze_file_srp(dnt_go, "pkg/db.go").unwrap().unwrap();
    assert!(dnt_prof.is_generated_or_declarative);

    // Declarative-only file without functions is marked generated/declarative.
    let decl_rs = "pub const A: i32 = 1;\npub enum Mode { Fast, Safe }\n";
    let decl_prof = analyze_file_srp(decl_rs, "src/consts.rs").unwrap().unwrap();
    assert!(decl_prof.is_generated_or_declarative);
    assert_eq!(decl_prof.prod_non_test_lines, 2);

    // Marker strings in code lines (outside comments) must NOT trigger generated detection.
    let literal_rs = r#"
const MARKERS: &[&str] = &["@generated", "do not edit", "code generated by"];
pub fn check_markers(input: &str) -> bool {
    MARKERS.iter().any(|m| input.contains(m))
}
"#;
    let literal_prof = analyze_file_srp(literal_rs, "src/markers.rs")
        .unwrap()
        .unwrap();
    assert!(!literal_prof.is_generated_or_declarative);

    // Marker after closing block comment delimiter on the same line is code, not comment.
    let after_block_rs =
        "/* header */ const TAG: &str = \"@generated\";\npub fn f() -> i32 { 1 }\n";
    let after_block_prof = analyze_file_srp(after_block_rs, "src/after_block.rs")
        .unwrap()
        .unwrap();
    assert!(!after_block_prof.is_generated_or_declarative);

    // Multiline block comment and Python '#' comment headers DO trigger generated detection.
    let block_gen_rs = "/*\n * @generated by tool\n */\npub fn f() -> i32 { 1 }\n";
    let block_gen_prof = analyze_file_srp(block_gen_rs, "src/block_gen.rs")
        .unwrap()
        .unwrap();
    assert!(block_gen_prof.is_generated_or_declarative);

    let py_gen = "# @generated by script\ndef run() -> int:\n    return 1\n";
    assert!(
        analyze_file_srp(py_gen, "app/gen.py")
            .unwrap()
            .unwrap()
            .is_generated_or_declarative
    );
    let py_lit = "MARKER = \"@generated\"\ndef run() -> str:\n    return MARKER\n";
    assert!(
        !analyze_file_srp(py_lit, "app/lit.py")
            .unwrap()
            .unwrap()
            .is_generated_or_declarative
    );
}

#[test]
fn complexity_nesting_and_bool_params_across_languages() {
    // Rust: `?` does not inflate cyclomatic complexity; `else if` stays flat at nesting depth 1.
    let rs_src = r#"
impl Service {
    fn evaluate(&self, a: bool, b: i32, c: bool) -> Result<i32, String> {
        let parsed = parse_num(b)?;
        let checked = verify_num(parsed)?;
        if a && c {
            return Ok(checked);
        } else if a || c {
            return Ok(checked + 1);
        } else {
            for i in 0..checked {
                match i {
                    0 => continue,
                    _ => return Ok(i),
                }
            }
        }
        Ok(0)
    }
}
"#;
    let rs_prof = analyze_file_srp(rs_src, "src/svc.rs").unwrap().unwrap();
    let eval = sym(&rs_prof.symbols, "Service::evaluate");
    assert_eq!(eval.param_count, 3);
    assert_eq!(eval.bool_param_count, 2);
    // 1 base + if + (&&) + else-if + (||) + for + 2 match arms = 8 (the two `?` add 0).
    assert_eq!(eval.cyclomatic_complexity, 8);
    // else -> for -> match = depth 3 (else-if does not add extra nesting).
    assert_eq!(eval.max_nesting, 3);

    // TypeScript: boolean union counted as bool param.
    let ts_src = r#"
export function render(show: boolean, label?: string, compact?: boolean | undefined): number {
    if (show && compact) {
        return 1;
    } else if (show) {
        return 2;
    }
    return label ? 3 : 4;
}
"#;
    let ts_prof = analyze_file_srp(ts_src, "web/render.ts").unwrap().unwrap();
    let render = sym(&ts_prof.symbols, "render");
    assert_eq!(render.param_count, 3);
    assert_eq!(render.bool_param_count, 2);
    assert_eq!(render.max_nesting, 1);
    assert_eq!(render.cyclomatic_complexity, 5);

    // JavaScript: untyped params produce bool_param_count = 0.
    let js_src = "function toggle(flag, other) { if (flag || other) { return 1; } return 0; }\n";
    let js_prof = analyze_file_srp(js_src, "web/toggle.js").unwrap().unwrap();
    let toggle = sym(&js_prof.symbols, "toggle");
    assert_eq!(toggle.param_count, 2);
    assert_eq!(toggle.bool_param_count, 0);
    assert_eq!(toggle.cyclomatic_complexity, 3);

    // Python: self ignored; bool and bool | None counted; elif stays flat.
    let py_src = r#"
class Handler:
    def check(self, enabled: bool, strict: bool | None = None, name: str = "") -> int:
        if enabled and strict:
            return 1
        elif enabled:
            return 2
        return 0
"#;
    let py_prof = analyze_file_srp(py_src, "app/handler.py").unwrap().unwrap();
    let check = sym(&py_prof.symbols, "Handler::check");
    assert_eq!(check.param_count, 3);
    assert_eq!(check.bool_param_count, 2);
    assert_eq!(check.max_nesting, 1);
    assert_eq!(check.cyclomatic_complexity, 4);

    // Go: grouped `a, b bool` multiplies bool_param_count by name count.
    let go_src = r#"
package svc

func Process(a, b bool, c int, d string) int {
    if a && b {
        for i := 0; i < c; i++ {
            if len(d) > i {
                return i
            }
        }
    }
    return 0
}
"#;
    let go_prof = analyze_file_srp(go_src, "pkg/svc.go").unwrap().unwrap();
    let process = sym(&go_prof.symbols, "Process");
    assert_eq!(process.param_count, 4);
    assert_eq!(process.bool_param_count, 2);
    assert_eq!(process.max_nesting, 3);
    assert_eq!(process.cyclomatic_complexity, 5);

    // GDScript: typed bool params, elif flat.
    let gd_src = r#"
func decide(a: bool, b: int, c: bool) -> int:
	if a and c:
		return b
	elif a:
		return 1
	return 0
"#;
    let gd_prof = analyze_file_srp(gd_src, "scripts/decide.gd")
        .unwrap()
        .unwrap();
    let decide = sym(&gd_prof.symbols, "decide");
    assert_eq!(decide.param_count, 3);
    assert_eq!(decide.bool_param_count, 2);
    assert_eq!(decide.max_nesting, 1);
    assert_eq!(decide.cyclomatic_complexity, 4);
}

#[test]
fn pass_through_wrapper_detected_even_below_fingerprint_threshold() {
    // Rust
    let rs_src = r#"
fn forward(a: i32, b: i32) -> i32 {
    inner_work(a, b)
}
fn transformed(a: i32, b: i32) -> i32 {
    inner_work(a + 1, b)
}
fn mapped_err(a: i32) -> Result<i32, String> {
    fallible(a).map_err(|e| e.to_string())
}
fn multi_stmt(a: i32) -> i32 {
    let x = a;
    inner_one(x)
}
fn new_setup_token() -> String {
    accounts::new_token()
}
impl Policy {
    pub fn allow_all() -> Self {
        Self::default()
    }
}
fn default_origin_host() -> String {
    core_cfg::DEFAULT_BIND_HOST.into()
}
fn default_provider() -> String {
    PROVIDER_GITHUB_APP.to_string()
}
fn default_owned() -> String {
    DEFAULT_LABEL.to_owned()
}
"#;
    let rs_prof = analyze_file_srp(rs_src, "src/wrap.rs").unwrap().unwrap();
    let fwd = sym(&rs_prof.symbols, "forward");
    assert!(fwd.is_pass_through_wrapper, "Rust forward wrapper");
    assert_eq!(fwd.exact_norm_hash, None);
    assert_eq!(fwd.shingle_sig, None);
    assert!(sym(&rs_prof.symbols, "new_setup_token").is_pass_through_wrapper);
    assert!(!sym(&rs_prof.symbols, "transformed").is_pass_through_wrapper);
    assert!(!sym(&rs_prof.symbols, "mapped_err").is_pass_through_wrapper);
    assert!(!sym(&rs_prof.symbols, "multi_stmt").is_pass_through_wrapper);
    assert!(!sym(&rs_prof.symbols, "Policy::allow_all").is_pass_through_wrapper);
    assert!(!sym(&rs_prof.symbols, "default_origin_host").is_pass_through_wrapper);
    assert!(!sym(&rs_prof.symbols, "default_provider").is_pass_through_wrapper);
    assert!(!sym(&rs_prof.symbols, "default_owned").is_pass_through_wrapper);

    // TypeScript
    let ts_src = r#"
export function fwdTs(a: number, b: number) {
    return innerTs(a, b);
}
export function modTs(a: number, b: number) {
    return innerTs(a, b + 1);
}
"#;
    let ts_prof = analyze_file_srp(ts_src, "web/wrap.ts").unwrap().unwrap();
    assert!(sym(&ts_prof.symbols, "fwdTs").is_pass_through_wrapper);
    assert!(!sym(&ts_prof.symbols, "modTs").is_pass_through_wrapper);

    // JavaScript
    let js_src = r#"
const fwdArrow = (a, b) => innerJs(a, b);
const extraArg = (a) => innerJs(a, 1);
"#;
    let js_prof = analyze_file_srp(js_src, "web/wrap.js").unwrap().unwrap();
    assert!(sym(&js_prof.symbols, "fwdArrow").is_pass_through_wrapper);
    assert!(!sym(&js_prof.symbols, "extraArg").is_pass_through_wrapper);

    // Python
    let py_src = r#"
def fwd_py(a: int, b: int) -> int:
    """Thin wrapper."""
    return inner_py(a, b)

def mod_py(a: int, b: int) -> int:
    return inner_py(a, b + 1)
"#;
    let py_prof = analyze_file_srp(py_src, "app/wrap.py").unwrap().unwrap();
    assert!(sym(&py_prof.symbols, "fwd_py").is_pass_through_wrapper);
    assert!(!sym(&py_prof.symbols, "mod_py").is_pass_through_wrapper);

    // Go
    let go_src = r#"
package wrap

func FwdGo(a int, b int) int {
    return innerGo(a, b)
}

func ModGo(a int, b int) int {
    return innerGo(a, b+1)
}
"#;
    let go_prof = analyze_file_srp(go_src, "pkg/wrap.go").unwrap().unwrap();
    assert!(sym(&go_prof.symbols, "FwdGo").is_pass_through_wrapper);
    assert!(!sym(&go_prof.symbols, "ModGo").is_pass_through_wrapper);

    // GDScript
    let gd_src = r#"
func fwd_gd(a: int, b: int) -> int:
	return inner_gd(a, b)

func fwd_gd_member(a: int) -> int:
	return helper.run(a)

func mod_gd(a: int, b: int) -> int:
	return inner_gd(a, b + 1)
"#;
    let gd_prof = analyze_file_srp_in(gd_src, AstLanguage::GdScript, "scripts/wrap.gd").unwrap();
    assert!(sym(&gd_prof.symbols, "fwd_gd").is_pass_through_wrapper);
    assert!(sym(&gd_prof.symbols, "fwd_gd_member").is_pass_through_wrapper);
    assert!(!sym(&gd_prof.symbols, "mod_gd").is_pass_through_wrapper);
}
