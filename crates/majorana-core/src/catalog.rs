//! The fleet catalog: server configuration (parsed from the
//! Codex-shaped `config.toml` of record) and the discovered
//! catalog (tools, resources, skills per server) that the
//! generator materializes.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::PathBuf;

/// One `[mcp_servers.<name>]` entry from the config of record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    /// Absent for remote (URL) servers: majorana projects stdio
    /// servers; a remote entry becomes a named gap in the
    /// catalog, never a parse failure.
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub cwd: Option<PathBuf>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// A config may disable a server; majorana never starts those.
    #[serde(default)]
    pub enabled: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct ConfigFile {
    #[serde(default)]
    mcp_servers: BTreeMap<String, ServerConfig>,
}

/// Parse the config of record into server configs, sorted by
/// name (BTreeMap order) so discovery order is deterministic.
pub fn parse_config(text: &str) -> Result<BTreeMap<String, ServerConfig>, String> {
    let parsed: ConfigFile =
        toml::from_str(text).map_err(|e| format!("config parse failed: {e}"))?;
    Ok(parsed.mcp_servers)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ToolAnnotations {
    #[serde(rename = "readOnlyHint", default)]
    pub read_only: Option<bool>,
    #[serde(rename = "destructiveHint", default)]
    pub destructive: Option<bool>,
    #[serde(rename = "idempotentHint", default)]
    pub idempotent: Option<bool>,
    #[serde(rename = "openWorldHint", default)]
    pub open_world: Option<bool>,
}

impl ToolAnnotations {
    /// The gate's read-only test: explicitly read-only AND not
    /// destructive. Absent annotations are NOT read-only — an
    /// unannotated tool is write-shaped until allowlisted.
    pub fn is_read_only(&self) -> bool {
        self.read_only == Some(true) && self.destructive != Some(true)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolDef {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(rename = "inputSchema")]
    pub input_schema: serde_json::Value,
    #[serde(default)]
    pub annotations: ToolAnnotations,
}

impl ToolDef {
    /// SHA-256 of the canonical form of the input schema. The
    /// gate revalidates this at invocation time against a fresh
    /// `tools/list`, so a script written for one schema cannot
    /// silently invoke another.
    pub fn schema_sha256(&self) -> String {
        sha256_hex(canonical_json(&self.input_schema).as_bytes())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResourceDef {
    pub uri: String,
    #[serde(default)]
    pub name: String,
    #[serde(rename = "mimeType", default)]
    pub mime_type: Option<String>,
    #[serde(default)]
    pub size: Option<u64>,
}

/// Discovery outcome for one server. A server that does not
/// answer is carried in the catalog with `status` naming the
/// failure — a named gap, never a silent omission.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerCatalog {
    pub name: String,
    pub status: String,
    #[serde(default)]
    pub server_info: Option<serde_json::Value>,
    #[serde(default)]
    pub tools: Vec<ToolDef>,
    #[serde(default)]
    pub resources: Vec<ResourceDef>,
    /// Fetched resource bytes, keyed by URI. Bounded at fetch
    /// time (see `mcp::fetch_resources`); a resource over the cap
    /// is present here as a stub marker in `stubbed`.
    #[serde(default)]
    pub resource_bytes: BTreeMap<String, Vec<u8>>,
    #[serde(default)]
    pub stubbed: Vec<String>,
}

impl ServerCatalog {
    pub fn failed(name: &str, why: &str) -> Self {
        ServerCatalog {
            name: name.to_string(),
            status: format!("FAILED: {why}"),
            server_info: None,
            tools: Vec::new(),
            resources: Vec::new(),
            resource_bytes: BTreeMap::new(),
            stubbed: Vec::new(),
        }
    }
    pub fn skills(&self) -> Vec<&ResourceDef> {
        self.resources
            .iter()
            .filter(|r| r.uri.starts_with("skill://"))
            .collect()
    }
}

/// The whole discovered fleet catalog.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Catalog {
    pub servers: Vec<ServerCatalog>,
}

impl Catalog {
    pub fn sort_deterministic(&mut self) {
        self.servers.sort_by(|a, b| a.name.cmp(&b.name));
        for s in &mut self.servers {
            s.tools.sort_by(|a, b| a.name.cmp(&b.name));
            s.resources.sort_by(|a, b| a.uri.cmp(&b.uri));
            s.stubbed.sort();
        }
    }
    /// Canonical JSON (object keys sorted recursively) — the
    /// bytes the catalog hash and the tree's `catalog.json` use.
    pub fn canonical_json(&self) -> String {
        canonical_json(&serde_json::to_value(self).unwrap_or(serde_json::Value::Null))
    }
    pub fn sha256(&self) -> String {
        sha256_hex(self.canonical_json().as_bytes())
    }
    pub fn find_tool(&self, server: &str, tool: &str) -> Option<&ToolDef> {
        self.servers
            .iter()
            .find(|s| s.name == server)?
            .tools
            .iter()
            .find(|t| t.name == tool)
    }
}

/// Canonicalize a JSON value: object keys sorted recursively,
/// arrays kept in order, scalars as-is; then serialize compactly.
pub fn canonical_json(v: &serde_json::Value) -> String {
    fn canon(v: &serde_json::Value) -> serde_json::Value {
        match v {
            serde_json::Value::Object(map) => {
                let mut keys: Vec<&String> = map.keys().collect();
                keys.sort();
                let mut out = serde_json::Map::new();
                for k in keys {
                    out.insert(k.clone(), canon(&map[k]));
                }
                serde_json::Value::Object(out)
            }
            serde_json::Value::Array(items) => {
                serde_json::Value::Array(items.iter().map(canon).collect())
            }
            other => other.clone(),
        }
    }
    serde_json::to_string(&canon(v)).unwrap_or_default()
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    format!("{:x}", h.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn annotations_read_only_test() {
        let mut a = ToolAnnotations::default();
        assert!(!a.is_read_only(), "unannotated is not read-only");
        a.read_only = Some(true);
        assert!(a.is_read_only());
        a.destructive = Some(true);
        assert!(!a.is_read_only(), "destructive defeats read-only");
    }

    #[test]
    fn config_parse_reads_servers() {
        let text = r#"
[mcp_servers.alpha]
command = "/bin/alpha"
args = ["serve"]
cwd = "/tmp"

[mcp_servers.beta]
command = "/bin/beta"

[mcp_servers.beta.env]
KEY = "value"
"#;
        let parsed = parse_config(text).expect("parse");
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed["alpha"].args, vec!["serve".to_string()]);
        assert_eq!(parsed["beta"].env["KEY"], "value");
    }

    #[test]
    fn canonical_json_sorts_keys() {
        let v = serde_json::json!({"b": 1, "a": {"d": 4, "c": 3}});
        assert_eq!(canonical_json(&v), "{\"a\":{\"c\":3,\"d\":4},\"b\":1}");
    }

    #[test]
    fn catalog_hash_is_stable_under_key_order() {
        let t1 = ToolDef {
            name: "t".into(),
            description: String::new(),
            input_schema: serde_json::json!({"type":"object","properties":{"x":{"type":"string"}}}),
            annotations: ToolAnnotations::default(),
        };
        let t2 = ToolDef {
            input_schema: serde_json::json!({"properties":{"x":{"type":"string"}},"type":"object"}),
            ..t1.clone()
        };
        assert_eq!(t1.schema_sha256(), t2.schema_sha256());
    }
}
