//! MCP resource specifications and `resources/list` / `resources/read` handlers.

use super::prompts::PROMPTS;
use serde_json::{Value, json};

pub struct ResourceSpec {
    pub uri: &'static str,
    pub name: &'static str,
    pub title: &'static str,
    pub description: &'static str,
    pub mime_type: &'static str,
    pub text: &'static str,
}

pub const RESOURCES: &[ResourceSpec] = &[
    ResourceSpec {
        uri: "mcp-studio://profile/active",
        name: "active-profile",
        title: "Active User & Project Profile Constitution",
        description: "Live combined Global User Profile (SQLite), Project Profile (<knowledge_dir>/project-profile.md), compact constitution digest, and audit_due status for this workspace.",
        mime_type: "application/json",
        text: "{\"note\": \"Read via workspace MCP endpoint for live profile state.\"}",
    },
    ResourceSpec {
        uri: "mcp-studio://skills/workflow-and-coding",
        name: "workflow-and-coding",
        title: "End-to-End Multi-Agent Workflow & Coding Lifecycle",
        description: "Complete guide from session handshake and role check to ticket creation, virtual editing, and commit.",
        mime_type: "text/markdown",
        text: PROMPTS[0].body,
    },
    ResourceSpec {
        uri: "mcp-studio://skills/ticket-creation-rules",
        name: "ticket-creation-rules",
        title: "Ticket & Plan Creation Contract",
        description: "Required fields, files manifest syntax, knowledge_refs validation, and delegation rules.",
        mime_type: "text/markdown",
        text: PROMPTS[1].body,
    },
    ResourceSpec {
        uri: "mcp-studio://skills/coding-lifecycle",
        name: "coding-lifecycle",
        title: "Safe Virtual Editor Coding Playbook",
        description: "When coding is allowed to start, buffer TTL rules, AST symbol editing, and atomic commit.",
        mime_type: "text/markdown",
        text: PROMPTS[2].body,
    },
    ResourceSpec {
        uri: "mcp-studio://skills/session-roles-and-waiting",
        name: "session-roles-and-waiting",
        title: "Session Roles (Lead Planner vs Worker) & Waiting Rules",
        description: "How to tell whether your session should plan/create tickets, claim work, or wait for tickets.",
        mime_type: "text/markdown",
        text: PROMPTS[3].body,
    },
];

pub fn resources_list_json() -> Value {
    json!({
        "resources": RESOURCES.iter().map(|r| json!({
            "uri": r.uri,
            "name": r.name,
            "title": r.title,
            "description": r.description,
            "mimeType": r.mime_type,
        })).collect::<Vec<_>>()
    })
}

pub fn resource_read_json(uri: &str) -> Result<Value, String> {
    let Some(spec) = RESOURCES.iter().find(|r| r.uri == uri) else {
        return Err(format!("unknown resource '{uri}'"));
    };
    Ok(json!({
        "contents": [
            {
                "uri": spec.uri,
                "mimeType": spec.mime_type,
                "text": spec.text,
            }
        ]
    }))
}
