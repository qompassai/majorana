//! A minimal MCP stdio client for the modern era
//! (protocol 2026-07-28): no `initialize` handshake; every
//! request carries `_meta` with the protocol version and client
//! capabilities inside `params`, and `server/discover` opens the
//! session. Verified against the fleet's servers of record
//! (bloch answers this exact shape).
//!
//! Synchronous by design: one reader thread per child process,
//! requests serialized per session, every wait bounded by a
//! deadline. A server that misses its deadline is a named
//! failure, never a hang.

use crate::catalog::{ResourceDef, ServerCatalog, ServerConfig, ToolDef};
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

pub const PROTOCOL_VERSION: &str = "2026-07-28";
/// Per-request deadline for list/discover calls.
pub const LIST_TIMEOUT: Duration = Duration::from_secs(20);
/// Per-request deadline for tool calls (tools may do real work).
pub const CALL_TIMEOUT: Duration = Duration::from_secs(120);
/// Resource fetch bounds (study §4: the tree stays small).
pub const MAX_RESOURCES_PER_SERVER: usize = 512;
pub const MAX_RESOURCE_BYTES: usize = 1_048_576;

fn meta_params(extra: Value) -> Value {
    let mut params = json!({
        "_meta": {
            "io.modelcontextprotocol/protocolVersion": PROTOCOL_VERSION,
            "io.modelcontextprotocol/clientCapabilities": {},
            "io.modelcontextprotocol/clientInfo": {"name": "majorana", "version": "0.1.0"}
        }
    });
    if let (Some(p), Some(e)) = (params.as_object_mut(), extra.as_object()) {
        for (k, v) in e {
            p.insert(k.clone(), v.clone());
        }
    }
    params
}

pub struct McpClient {
    child: Child,
    stdin: ChildStdin,
    rx: mpsc::Receiver<String>,
    next_id: u64,
}

impl McpClient {
    pub fn spawn(cfg: &ServerConfig) -> Result<McpClient, String> {
        let command = cfg
            .command
            .as_deref()
            .ok_or("server has no stdio command (remote/URL server)")?;
        let mut cmd = Command::new(command);
        cmd.args(&cfg.args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        if let Some(cwd) = &cfg.cwd {
            cmd.current_dir(cwd);
        }
        for (k, v) in &cfg.env {
            cmd.env(k, v);
        }
        let mut child = cmd.spawn().map_err(|e| format!("spawn {command}: {e}"))?;
        let stdin = child.stdin.take().ok_or("child stdin missing")?;
        let stdout = child.stdout.take().ok_or("child stdout missing")?;
        let (tx, rx) = mpsc::channel::<String>();
        std::thread::spawn(move || {
            let reader = BufReader::new(stdout);
            for line in reader.lines() {
                match line {
                    Ok(l) => {
                        if tx.send(l).is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        });
        Ok(McpClient {
            child,
            stdin,
            rx,
            next_id: 1,
        })
    }

    /// One request/response round trip. Notifications and
    /// server-initiated requests are skipped while waiting for
    /// our response id.
    pub fn request(
        &mut self,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<Value, String> {
        let id = self.next_id;
        self.next_id += 1;
        let msg =
            json!({"jsonrpc": "2.0", "id": id, "method": method, "params": meta_params(params)});
        let line = serde_json::to_string(&msg).map_err(|e| e.to_string())?;
        self.stdin
            .write_all(line.as_bytes())
            .and_then(|_| self.stdin.write_all(b"\n"))
            .and_then(|_| self.stdin.flush())
            .map_err(|e| format!("write to server: {e}"))?;
        loop {
            let raw = self.rx.recv_timeout(timeout).map_err(|e| match e {
                mpsc::RecvTimeoutError::Timeout => {
                    format!("timeout after {timeout:?} waiting for {method}")
                }
                mpsc::RecvTimeoutError::Disconnected => format!(
                    "server closed the connection while waiting for {method} (process exited?)"
                ),
            })?;
            let v: Value =
                serde_json::from_str(&raw).map_err(|e| format!("bad server JSON: {e}"))?;
            if v.get("id").and_then(Value::as_u64) != Some(id) {
                continue; // a notification or unrelated message
            }
            if let Some(err) = v.get("error") {
                return Err(format!(
                    "{method}: {}",
                    err.get("message")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown error")
                ));
            }
            return Ok(v.get("result").cloned().unwrap_or(Value::Null));
        }
    }

    pub fn discover(&mut self) -> Result<Value, String> {
        self.request("server/discover", json!({}), LIST_TIMEOUT)
    }

    fn list_paginated<T: serde::de::DeserializeOwned>(
        &mut self,
        method: &str,
        key: &str,
    ) -> Result<Vec<T>, String> {
        let mut out = Vec::new();
        let mut cursor: Option<String> = None;
        loop {
            let mut params = json!({});
            if let Some(c) = &cursor {
                params["cursor"] = json!(c);
            }
            let result = self.request(method, params, LIST_TIMEOUT)?;
            let items = result.get(key).cloned().unwrap_or(Value::Array(Vec::new()));
            let mut page: Vec<T> =
                serde_json::from_value(items).map_err(|e| format!("{method} decode: {e}"))?;
            out.append(&mut page);
            cursor = result
                .get("nextCursor")
                .and_then(Value::as_str)
                .map(str::to_string);
            if cursor.is_none() {
                return Ok(out);
            }
        }
    }

    pub fn tools_list(&mut self) -> Result<Vec<ToolDef>, String> {
        self.list_paginated("tools/list", "tools")
    }

    pub fn resources_list(&mut self) -> Result<Vec<ResourceDef>, String> {
        self.list_paginated("resources/list", "resources")
    }

    pub fn resources_read(&mut self, uri: &str) -> Result<Vec<u8>, String> {
        let result = self.request("resources/read", json!({"uri": uri}), LIST_TIMEOUT)?;
        let contents = result
            .get("contents")
            .and_then(Value::as_array)
            .ok_or("resources/read: no contents")?;
        for item in contents {
            if let Some(text) = item.get("text").and_then(Value::as_str) {
                return Ok(text.as_bytes().to_vec());
            }
            if let Some(blob) = item.get("blob").and_then(Value::as_str) {
                use std::io::Read;
                let mut dec = base64_reader(blob);
                let mut buf = Vec::new();
                dec.read_to_end(&mut buf).map_err(|e| e.to_string())?;
                return Ok(buf);
            }
        }
        Err("resources/read: empty contents".to_string())
    }

    pub fn tools_call(&mut self, name: &str, arguments: Value) -> Result<Value, String> {
        self.request(
            "tools/call",
            json!({"name": name, "arguments": arguments}),
            CALL_TIMEOUT,
        )
    }
}

impl Drop for McpClient {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Minimal base64 decoder (std-only) sufficient for resource
/// blobs; returns a reader over the decoded bytes.
fn base64_reader(s: &str) -> impl std::io::Read {
    fn val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let bytes: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    let mut out2 = Vec::with_capacity(bytes.len() * 3 / 4);
    for chunk in bytes.chunks(4) {
        let vals: Vec<u8> = chunk.iter().filter_map(|&b| val(b)).collect();
        if vals.len() >= 2 {
            out2.push((vals[0] << 2) | (vals[1] >> 4));
        }
        if vals.len() >= 3 {
            out2.push((vals[1] << 4) | (vals[2] >> 2));
        }
        if vals.len() >= 4 {
            out2.push((vals[2] << 6) | vals[3]);
        }
    }
    std::io::Cursor::new(out2)
}

/// Discover one server's full catalog (tools + resources +
/// fetched bytes under the bounds). Failure at any step yields
/// a `ServerCatalog::failed` naming the step.
pub fn discover_server(name: &str, cfg: &ServerConfig) -> ServerCatalog {
    if cfg.command.is_none() {
        return ServerCatalog::failed(
            name,
            "no stdio command in config (remote/URL server) - stdio projection only",
        );
    }
    let mut client = match McpClient::spawn(cfg) {
        Ok(c) => c,
        Err(e) => return ServerCatalog::failed(name, &e),
    };
    let discovered = match client.discover() {
        Ok(v) => v,
        Err(e) => return ServerCatalog::failed(name, &e),
    };
    let server_info = discovered
        .get("_meta")
        .and_then(|m| m.get("io.modelcontextprotocol/serverInfo"))
        .cloned();
    let tools = match client.tools_list() {
        Ok(t) => t,
        Err(e) => return ServerCatalog::failed(name, &e),
    };
    // Resources are optional in MCP: a failed list is an empty list.
    let resources = client.resources_list().unwrap_or_default();
    let mut cat = ServerCatalog {
        name: name.to_string(),
        status: "ok".to_string(),
        server_info,
        tools,
        resources,
        resource_bytes: Default::default(),
        stubbed: Vec::new(),
    };
    fetch_resources(&mut client, &mut cat);
    cat
}

/// Per-server wall-clock budget for resource fetching. A
/// server with many slow resources (gunsmith measured 26 s
/// sequential, 64 s under fleet-wide parallel load on
/// 2026-12-14) must not set the regeneration pace: past the
/// budget the remaining resources take the same stub path as
/// over-cap ones — a named stub file carrying the live-fetch
/// command — so the bound is honest, not silent.
pub const RESOURCE_FETCH_BUDGET_MS: u128 = 15_000;

/// Fetch resource bytes into the catalog under the study's
/// bounds: at most MAX_RESOURCES_PER_SERVER resources, at most
/// MAX_RESOURCE_BYTES each, within RESOURCE_FETCH_BUDGET_MS;
/// anything over (or unreadable, or past the budget) is
/// recorded in `stubbed` and materializes as a stub file.
pub fn fetch_resources(client: &mut McpClient, cat: &mut ServerCatalog) {
    let started = std::time::Instant::now();
    let uris: Vec<String> = cat
        .resources
        .iter()
        .take(MAX_RESOURCES_PER_SERVER)
        .map(|r| r.uri.clone())
        .collect();
    let mut iter = uris.into_iter().peekable();
    while let Some(uri) = iter.next() {
        if started.elapsed().as_millis() > RESOURCE_FETCH_BUDGET_MS {
            cat.stubbed.push(uri);
            cat.stubbed.extend(iter);
            break;
        }
        match client.resources_read(&uri) {
            Ok(bytes) if bytes.len() <= MAX_RESOURCE_BYTES => {
                cat.resource_bytes.insert(uri, bytes);
            }
            Ok(_) => cat.stubbed.push(uri),
            Err(_) => cat.stubbed.push(uri),
        }
    }
    if cat.resources.len() > MAX_RESOURCES_PER_SERVER {
        for r in &cat.resources[MAX_RESOURCES_PER_SERVER..] {
            cat.stubbed.push(r.uri.clone());
        }
    }
}
