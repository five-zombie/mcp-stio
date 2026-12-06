//! Multi-language tree-sitter AST extraction, reference lookup, syntax check,
//! and `public_contract_hash` tests (`T-15.1` / `D37`).

use std::path::PathBuf;

use mcp_studio_ast_engine::{
    AstLanguage, CompositeSymbolSource, ContractHash, SymbolKind, SymbolSource, SymbolSourceMode,
    TreeSitterSource, check_syntax_in, definition_name_range_in, public_contract_hash_detail_in,
    public_contract_hash_in,
};

#[test]
fn language_detection_from_path_and_alias() {
    assert_eq!(
        AstLanguage::from_path("src/lib.rs"),
        Some(AstLanguage::Rust)
    );
    assert_eq!(
        AstLanguage::from_path("web/src/client.ts"),
        Some(AstLanguage::TypeScript)
    );
    assert_eq!(
        AstLanguage::from_path("web/src/App.tsx"),
        Some(AstLanguage::Tsx)
    );
    assert_eq!(
        AstLanguage::from_path("scripts/worker.mjs"),
        Some(AstLanguage::JavaScript)
    );
    assert_eq!(
        AstLanguage::from_path("tools/indexer.py"),
        Some(AstLanguage::Python)
    );
    assert_eq!(
        AstLanguage::from_path("cmd/bridge/main.go"),
        Some(AstLanguage::Go)
    );
    assert_eq!(
        AstLanguage::from_path("scenes/player/controller.gd"),
        Some(AstLanguage::GdScript)
    );
    assert_eq!(AstLanguage::from_path("README.md"), None);
    assert!(AstLanguage::is_supported_path(
        "scenes/player/controller.gd"
    ));
    assert!(!AstLanguage::is_supported_path("assets/logo.png"));

    assert_eq!(AstLanguage::parse("GDScript"), Some(AstLanguage::GdScript));
    assert_eq!(AstLanguage::parse("golang"), Some(AstLanguage::Go));
    assert_eq!(AstLanguage::parse(".py"), Some(AstLanguage::Python));
}

#[test]
fn typescript_and_tsx_symbols_references_and_contract_hash() {
    let ts_src = r#"
export interface Greeter {
    greet(name: string): string;
}

export enum Role {
    Planner = "planner",
    Worker = "worker",
}

export class Service implements Greeter {
    public prefix: string;
    private secret: string;

    public greet(name: string): string {
        return `${this.prefix}: ${name}`;
    }

    private audit(msg: string): void {
        console.log(this.secret, msg);
    }
}

export function computeScore(base: number, bonus: number): number {
    return base + bonus;
}

function localHelper(x: number): number {
    return computeScore(x, 1);
}
"#;

    let ts = TreeSitterSource::for_path("src/service.ts");
    let syms = ts.list_symbols(ts_src).expect("parse ts");
    let names: Vec<&str> = syms.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(
        names,
        vec![
            "Greeter",
            "Role",
            "Service",
            "Service::greet",
            "Service::audit",
            "computeScore",
            "localHelper",
        ]
    );

    let find = |n: &str| syms.iter().find(|s| s.name == n).unwrap();
    assert_eq!(find("Greeter").kind, SymbolKind::Trait);
    assert!(find("Greeter").is_public);
    assert_eq!(find("Role").kind, SymbolKind::Enum);
    assert!(find("Role").is_public);
    assert_eq!(find("Service").kind, SymbolKind::Struct);
    assert!(find("Service::greet").is_public);
    assert!(!find("Service::audit").is_public);
    assert!(find("computeScore").is_public);
    assert!(!find("localHelper").is_public);

    // References exclude definition
    let refs = ts.find_references(ts_src, "computeScore").expect("refs");
    assert_eq!(refs.len(), 1);

    // Name range points to exact identifier
    let name_range = definition_name_range_in(ts_src, "Service::greet", AstLanguage::TypeScript)
        .expect("range")
        .expect("some");
    assert_eq!(&ts_src[name_range.start_byte..name_range.end_byte], "greet");

    // Contract hash ignores body & parameter names, changes on type change
    let h1 = public_contract_hash_in(ts_src, "computeScore", AstLanguage::TypeScript)
        .unwrap()
        .expect("public");
    let refactored = ts_src.replace(
        "export function computeScore(base: number, bonus: number): number {
    return base + bonus;
}",
        "export function computeScore(a: number, b: number): number {
    const sum = a + b;
    return sum * 2;
}",
    );
    let h2 = public_contract_hash_in(&refactored, "computeScore", AstLanguage::TypeScript)
        .unwrap()
        .expect("public");
    assert_eq!(h1, h2);

    let changed = ts_src.replace("bonus: number", "bonus: string");
    let h3 = public_contract_hash_in(&changed, "computeScore", AstLanguage::TypeScript)
        .unwrap()
        .expect("public");
    assert_ne!(h1, h3);

    assert_eq!(
        public_contract_hash_detail_in(ts_src, "localHelper", AstLanguage::TypeScript).unwrap(),
        ContractHash::NonPublic
    );

    // TSX syntax check & CompositeSymbolSource auto path detection
    let tsx_src =
        "export function Badge({ label }: { label: string }) { return <span>{label}</span>; }
";
    assert!(check_syntax_in(tsx_src, AstLanguage::Tsx).is_ok());
    assert!(
        check_syntax_in(
            "export function Broken( { return <div>; }",
            AstLanguage::Tsx
        )
        .is_err()
    );

    let comp = CompositeSymbolSource::new(SymbolSourceMode::Auto, ".")
        .with_knl_view_binary(PathBuf::from("/nonexistent/knl-view"))
        .with_file_path("src/Badge.tsx");
    let tsx_syms = comp.list_symbols(tsx_src).unwrap();
    assert_eq!(tsx_syms.len(), 1);
    assert_eq!(tsx_syms[0].name, "Badge");
    assert!(tsx_syms[0].is_public);
}

#[test]
fn javascript_symbols_and_contract_hash() {
    let js_src = r#"
export class Counter {
    increment(step) {
        return step + 1;
    }

    #reset() {}
}

export const combine = (left, right) => {
    return left + right;
};

function helper(v) {
    return combine(v, 0);
}
"#;
    let js = TreeSitterSource::for_path("src/counter.js");
    let syms = js.list_symbols(js_src).expect("parse js");
    let names: Vec<&str> = syms.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(
        names,
        vec![
            "Counter",
            "Counter::increment",
            "Counter::#reset",
            "combine",
            "helper"
        ]
    );
    assert!(
        syms.iter()
            .find(|s| s.name == "Counter::increment")
            .unwrap()
            .is_public
    );
    assert!(
        !syms
            .iter()
            .find(|s| s.name == "Counter::#reset")
            .unwrap()
            .is_public
    );
    assert!(syms.iter().find(|s| s.name == "combine").unwrap().is_public);
    assert!(!syms.iter().find(|s| s.name == "helper").unwrap().is_public);

    let h1 = public_contract_hash_in(js_src, "combine", AstLanguage::JavaScript)
        .unwrap()
        .unwrap();
    let renamed_params = js_src.replace(
        "(left, right) => {
    return left + right;
}",
        "(a, b) => a * b",
    );
    let h2 = public_contract_hash_in(&renamed_params, "combine", AstLanguage::JavaScript)
        .unwrap()
        .unwrap();
    assert_eq!(h1, h2);

    let changed_arity = js_src.replace("(left, right)", "(left, right, extra)");
    let h3 = public_contract_hash_in(&changed_arity, "combine", AstLanguage::JavaScript)
        .unwrap()
        .unwrap();
    assert_ne!(h1, h3);
    assert!(check_syntax_in("export function bad( { ", AstLanguage::JavaScript).is_err());
}

#[test]
fn python_symbols_references_and_contract_hash() {
    let py_src = r#"
class Engine:
    def start(self, port: int) -> bool:
        return port > 0

    def _internal(self) -> None:
        pass

def calculate_total(price: float, qty: int = 1) -> float:
    return price * qty

def _secret_helper(x: int) -> int:
    return int(calculate_total(float(x)))
"#;
    let py = TreeSitterSource::for_path("pkg/engine.py");
    let syms = py.list_symbols(py_src).expect("parse py");
    let names: Vec<&str> = syms.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(
        names,
        vec![
            "Engine",
            "Engine::start",
            "Engine::_internal",
            "calculate_total",
            "_secret_helper",
        ]
    );
    assert!(
        syms.iter()
            .find(|s| s.name == "Engine::start")
            .unwrap()
            .is_public
    );
    assert!(
        !syms
            .iter()
            .find(|s| s.name == "Engine::_internal")
            .unwrap()
            .is_public
    );
    assert!(
        syms.iter()
            .find(|s| s.name == "calculate_total")
            .unwrap()
            .is_public
    );
    assert!(
        !syms
            .iter()
            .find(|s| s.name == "_secret_helper")
            .unwrap()
            .is_public
    );

    let refs = py.find_references(py_src, "calculate_total").expect("refs");
    assert_eq!(refs.len(), 1);

    let h1 = public_contract_hash_in(py_src, "calculate_total", AstLanguage::Python)
        .unwrap()
        .unwrap();
    let refactored = py_src.replace(
        "def calculate_total(price: float, qty: int = 1) -> float:
    return price * qty",
        "def calculate_total(unit_price: float, count: int = 2) -> float:
    total = unit_price * count
    return round(total, 2)",
    );
    let h2 = public_contract_hash_in(&refactored, "calculate_total", AstLanguage::Python)
        .unwrap()
        .unwrap();
    assert_eq!(h1, h2);

    let changed_ret = py_src.replace("-> float:", "-> int:");
    let h3 = public_contract_hash_in(&changed_ret, "calculate_total", AstLanguage::Python)
        .unwrap()
        .unwrap();
    assert_ne!(h1, h3);
    assert!(
        check_syntax_in(
            "def broken(:
    pass
",
            AstLanguage::Python
        )
        .is_err()
    );
}

#[test]
fn go_symbols_references_and_contract_hash() {
    let go_src = r#"
package bridge

type Runner interface {
	Run(ctx string) error
}

type Server struct {
	Host   string
	Port   int
	secret string
}

func (s *Server) Start(workers int) error {
	return nil
}

func Add(a, b int) int {
	return a + b
}

func helper(x int) int {
	return Add(x, 1)
}
"#;
    let go = TreeSitterSource::for_path("internal/bridge/server.go");
    let syms = go.list_symbols(go_src).expect("parse go");
    let names: Vec<&str> = syms.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(
        names,
        vec!["Runner", "Server", "Server::Start", "Add", "helper"]
    );
    assert_eq!(
        syms.iter().find(|s| s.name == "Runner").unwrap().kind,
        SymbolKind::Trait
    );
    assert_eq!(
        syms.iter().find(|s| s.name == "Server").unwrap().kind,
        SymbolKind::Struct
    );
    assert!(
        syms.iter()
            .find(|s| s.name == "Server::Start")
            .unwrap()
            .is_public
    );
    assert!(syms.iter().find(|s| s.name == "Add").unwrap().is_public);
    assert!(!syms.iter().find(|s| s.name == "helper").unwrap().is_public);

    let refs = go.find_references(go_src, "Add").expect("refs");
    assert_eq!(refs.len(), 1);

    // Private struct field change keeps Server contract hash unchanged; exported field change alters it
    let srv_h1 = public_contract_hash_in(go_src, "Server", AstLanguage::Go)
        .unwrap()
        .unwrap();
    let priv_changed = go_src.replace("secret string", "secret []byte");
    assert_eq!(
        public_contract_hash_in(&priv_changed, "Server", AstLanguage::Go)
            .unwrap()
            .unwrap(),
        srv_h1
    );
    let pub_changed = go_src.replace("Port   int", "Port   uint16");
    assert_ne!(
        public_contract_hash_in(&pub_changed, "Server", AstLanguage::Go)
            .unwrap()
            .unwrap(),
        srv_h1
    );

    // Grouped parameter `a, b int` matches `x int, y int`
    let add_h1 = public_contract_hash_in(go_src, "Add", AstLanguage::Go)
        .unwrap()
        .unwrap();
    let add_expanded = go_src.replace("func Add(a, b int) int", "func Add(x int, y int) int");
    assert_eq!(
        public_contract_hash_in(&add_expanded, "Add", AstLanguage::Go)
            .unwrap()
            .unwrap(),
        add_h1
    );
    assert!(
        check_syntax_in(
            "package main
func Broken( {
",
            AstLanguage::Go
        )
        .is_err()
    );
}

#[test]
fn gdscript_symbols_references_and_contract_hash() {
    let gd_src = r#"
class_name PlayerController
extends CharacterBody3D

enum MoveState {
	IDLE,
	RUNNING,
}

class StaminaTracker:
	var max_stamina: float = 100.0

	func consume(amount: float) -> float:
		return max_stamina - amount

func take_damage(amount: int) -> int:
	return _clamp_hp(amount)

func _clamp_hp(val: int) -> int:
	return val
"#;
    let gd = TreeSitterSource::for_path("scripts/player_controller.gd");
    let syms = gd.list_symbols(gd_src).expect("parse gdscript");
    let names: Vec<&str> = syms.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(
        names,
        vec![
            "PlayerController",
            "MoveState",
            "StaminaTracker",
            "StaminaTracker::consume",
            "take_damage",
            "_clamp_hp",
        ]
    );
    assert_eq!(
        syms.iter()
            .find(|s| s.name == "PlayerController")
            .unwrap()
            .kind,
        SymbolKind::Struct
    );
    assert_eq!(
        syms.iter().find(|s| s.name == "MoveState").unwrap().kind,
        SymbolKind::Enum
    );
    assert!(
        syms.iter()
            .find(|s| s.name == "StaminaTracker::consume")
            .unwrap()
            .is_public
    );
    assert!(
        syms.iter()
            .find(|s| s.name == "take_damage")
            .unwrap()
            .is_public
    );
    assert!(
        !syms
            .iter()
            .find(|s| s.name == "_clamp_hp")
            .unwrap()
            .is_public
    );

    let refs = gd.find_references(gd_src, "_clamp_hp").expect("refs");
    assert_eq!(refs.len(), 1);

    let h1 = public_contract_hash_in(gd_src, "take_damage", AstLanguage::GdScript)
        .unwrap()
        .unwrap();
    let refactored = gd_src.replace(
        "func take_damage(amount: int) -> int:
	return _clamp_hp(amount)",
        "func take_damage(dmg: int) -> int:
	var clamped = _clamp_hp(dmg)
	return clamped",
    );
    let h2 = public_contract_hash_in(&refactored, "take_damage", AstLanguage::GdScript)
        .unwrap()
        .unwrap();
    assert_eq!(h1, h2);

    let changed = gd_src.replace(
        "func take_damage(amount: int) -> int:",
        "func take_damage(amount: float) -> int:",
    );
    let h3 = public_contract_hash_in(&changed, "take_damage", AstLanguage::GdScript)
        .unwrap()
        .unwrap();
    assert_ne!(h1, h3);
    assert!(
        check_syntax_in(
            "func broken(:
	pass
",
            AstLanguage::GdScript
        )
        .is_err()
    );
}
