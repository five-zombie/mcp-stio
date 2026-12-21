//! MCP Prompts, Resources, and Tool JSON Schema definitions (`T-SH.16`).

mod prompts;
mod resources;
mod schemas;

pub use self::prompts::{PROMPTS, PromptSpec, prompt_get_json, prompts_list_json};
pub use self::resources::{RESOURCES, ResourceSpec, resource_read_json, resources_list_json};
pub use self::schemas::tool_input_schema;
