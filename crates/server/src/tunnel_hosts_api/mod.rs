//! Control Plane REST API for Global Menu: Standalone Tunnel Host (`#tunnel-hosts`, F41 / FR-16).
//!
//! Manages Cloudflare Remote Tunnel routes decoupled from `workspaces` and `proxy_instances`,
//! reusing the shared instance-global Cloudflare credentials (`0014_cloudflare_global_settings.sql`
//! and AEAD secret `cloudflare_api_token` under `SecretOwnerType::Tunnel` / `"__global__"`),
//! tagging every DNS CNAME record with `managed-by:mcp-studio:tunnel_host:<id>`, and locking
//! origin hosts strictly to loopback with a mandatory manual port (`1..=65535`).

mod handlers;
mod helpers;
#[cfg(test)]
mod tests;

pub use handlers::{
    tunnel_hosts_cleanup_orphan, tunnel_hosts_create, tunnel_hosts_delete, tunnel_hosts_get,
    tunnel_hosts_list, tunnel_hosts_put, tunnel_hosts_sync, tunnel_hosts_zones,
};

use serde::Deserialize;

const SCOPE_TUNNEL_HOST: &str = "tunnel_host";
const SCOPE_ALL_MANAGED: &str = "all_managed";

#[derive(Debug, Deserialize, Default)]
pub struct ListTunnelHostsQuery {
    #[serde(default)]
    pub scope: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct TunnelHostPutBody {
    pub label: String,
    #[serde(default)]
    pub slug: Option<String>,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub account_id: Option<String>,
    #[serde(default)]
    pub tunnel_id: Option<String>,
    #[serde(default)]
    pub zone_id: Option<String>,
    #[serde(default)]
    pub subdomain: Option<String>,
    #[serde(default)]
    pub zone_name: Option<String>,
    #[serde(default = "default_scheme")]
    pub origin_scheme: String,
    #[serde(default = "default_origin_host")]
    pub origin_host: String,
    #[serde(default, alias = "origin_port_override")]
    pub origin_port: Option<u16>,
    #[serde(default = "default_true")]
    pub manage_dns: bool,
    #[serde(default = "default_true")]
    pub dns_proxied: bool,
    #[serde(default = "default_ttl")]
    pub dns_ttl: u32,
    #[serde(default = "default_connect_timeout")]
    pub connect_timeout_secs: u32,
    #[serde(default = "default_tls_timeout")]
    pub tls_timeout_secs: u32,
    #[serde(default = "default_tcp_keep_alive")]
    pub tcp_keep_alive_secs: u32,
    #[serde(default = "default_keep_alive_timeout")]
    pub keep_alive_timeout_secs: u32,
    #[serde(default = "default_keep_alive_conns")]
    pub keep_alive_connections: u32,
    #[serde(default)]
    pub http_host_header: Option<String>,
    #[serde(default)]
    pub no_tls_verify: bool,
    #[serde(default)]
    pub no_happy_eyeballs: bool,
}

fn default_scheme() -> String {
    "http".into()
}
fn default_origin_host() -> String {
    mcp_studio_core::DEFAULT_BIND_HOST.into()
}
fn default_true() -> bool {
    true
}
fn default_ttl() -> u32 {
    1
}
fn default_connect_timeout() -> u32 {
    30
}
fn default_tls_timeout() -> u32 {
    10
}
fn default_tcp_keep_alive() -> u32 {
    30
}
fn default_keep_alive_timeout() -> u32 {
    90
}
fn default_keep_alive_conns() -> u32 {
    100
}
