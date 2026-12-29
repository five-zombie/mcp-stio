//! Tool input JSON Schemas split by domain (`T-SH.16`).

mod editor_symbol;
mod helpers;
mod knowledge_asset;
mod runtime_git;
mod ticket_dispute;
mod web;
mod workflow_plan;

use serde_json::Value;

use self::helpers::schema_with;

/// Return the JSON Schema describing `tool`'s arguments (always including `session_prop`).
pub fn tool_input_schema(tool: &str, session_prop: Value) -> Value {
    if let Some(s) = workflow_plan::schema_for(tool, session_prop.clone()) {
        return s;
    }
    if let Some(s) = ticket_dispute::schema_for(tool, session_prop.clone()) {
        return s;
    }
    if let Some(s) = editor_symbol::schema_for(tool, session_prop.clone()) {
        return s;
    }
    if let Some(s) = knowledge_asset::schema_for(tool, session_prop.clone()) {
        return s;
    }
    if let Some(s) = runtime_git::schema_for(tool, session_prop.clone()) {
        return s;
    }
    if let Some(s) = web::schema_for(tool, session_prop.clone()) {
        return s;
    }
    schema_with(session_prop, vec![], &[])
}
