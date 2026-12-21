//! Shared JSON Schema builder helpers for MCP tool definitions.

use serde_json::{Value, json};

pub(super) fn schema_with(
    session_prop: Value,
    extra_props: Vec<(&str, Value)>,
    extra_required: &[&str],
) -> Value {
    let mut props = serde_json::Map::new();
    props.insert("session_id".to_string(), session_prop);
    for (k, v) in extra_props {
        props.insert(k.to_string(), v);
    }
    let mut req: Vec<Value> = vec![json!("session_id")];
    for r in extra_required {
        req.push(json!(r));
    }
    json!({
        "type": "object",
        "properties": Value::Object(props),
        "required": req,
        "additionalProperties": true
    })
}

pub(super) fn file_target_item_schema() -> Value {
    json!({
        "type": "object",
        "description": "Target file/symbol mutation entry. Paths under <knowledge_dir>/ are forbidden (use knowledge.* tools).",
        "properties": {
            "op": {
                "type": "string",
                "enum": ["create", "update", "delete"],
                "description": "'create' (new file, must not exist on disk), 'update' (existing file or created by upstream depends_on ticket), or 'delete' (remove file on commit)."
            },
            "path": {
                "type": "string",
                "description": "Relative path from workspace project_dir (e.g. 'src/auth/jwt.rs')."
            },
            "symbol": {
                "type": "string",
                "description": "Optional Rust symbol name (fn, struct, enum, trait, mod) for granular symbol-level locking and parallel editing."
            }
        },
        "required": ["op", "path"]
    })
}

pub(super) fn s(desc: &str) -> Value {
    json!({ "type": "string", "description": desc })
}

pub(super) fn i(desc: &str) -> Value {
    json!({ "type": "integer", "description": desc })
}

pub(super) fn b(desc: &str) -> Value {
    json!({ "type": "boolean", "description": desc })
}

pub(super) fn str_arr(desc: &str) -> Value {
    json!({ "type": "array", "items": { "type": "string" }, "description": desc })
}
