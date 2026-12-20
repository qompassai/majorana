//! majorana — the estate's materialized MCP filesystem projection
//! on btrfs.
//!
//! One binary, three roles (dual-usability: the same surface is
//! driven by hand from a shell and by code through the library):
//!
//! - `majorana gen`    — discover the fleet catalog and materialize
//!   a new generation: a read-only btrfs snapshot of the staging
//!   subvolume, with the `fleet/CURRENT` pointer file flipped to
//!   it atomically.
//! - `majorana gate`   — the invocation gate daemon: the sole
//!   holder of server sessions, listening on one Unix socket.
//!   Every generated tool script execs `majorana call`, which talks
//!   only to this socket. Caller identity is SO_PEERCRED; the
//!   policy is majorana-core's `decide()`; every decision lands in
//!   the append-only journal subvolume.
//! - `majorana call`   — the helper client the scripts exec.
//!
//! Plus the operator surface: `majorana seat` (per-seat snapshot
//! clone with allowlist-by-absence), `majorana bench` (the study's
//! acceptance measurements), `majorana census`, `majorana
//! journal-snapshot`, `majorana direct-call` / `direct-read`, and
//! `majorana id` (the harvest step-1 identity surface: credential,
//! grant, and review administration against a store file).

use majorana_core::catalog::{Catalog, ServerConfig, parse_config};
use majorana_core::generate::{
    GenOptions, census_tree, generate, rewrite_scripts_for_seat, tree_hash,
};
use majorana_core::identity::{Actor, IdentityStore, MintSpec, Permission, Role};
use majorana_core::journal::{Journal, JournalEntry, now_ts, read_entries};
use majorana_core::mcp::{McpClient, discover_server};
use majorana_core::naming::{merged_tool_filename, name_component};
use majorana_core::policy::{Allowlist, Decision, decide};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Instant;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = match run(&args) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("majorana: {e}");
            1
        }
    };
    std::process::exit(code);
}

fn run(args: &[String]) -> Result<i32, String> {
    let (cmd, rest) = args.split_first().ok_or(usage())?;
    match cmd.as_str() {
        "gen" => cmd_gen(&Opts::parse(rest)?),
        "gate" => cmd_gate(&Opts::parse(rest)?),
        "call" => cmd_call(rest),
        "seat" => cmd_seat(&Opts::parse(rest)?),
        "bench" => cmd_bench(&Opts::parse(rest)?),
        "census" => cmd_census(&Opts::parse(rest)?),
        "journal-snapshot" => cmd_journal_snapshot(&Opts::parse(rest)?),
        "direct-call" => cmd_direct_call(&Opts::parse(rest)?),
        "direct-read" => cmd_direct_read(&Opts::parse(rest)?),
        "id" => cmd_id(rest),
        _ => Err(usage()),
    }
}

fn usage() -> String {
    "usage: majorana <gen|gate|call|seat|bench|census|journal-snapshot|direct-call|direct-read|id> [options]".to_string()
}

/// Minimal `--key value` option parsing (no boolean flags; the
/// surface stays explicit).
struct Opts {
    map: BTreeMap<String, String>,
}

impl Opts {
    fn parse(args: &[String]) -> Result<Opts, String> {
        let mut map = BTreeMap::new();
        let mut i = 0;
        while i < args.len() {
            let key = args[i]
                .strip_prefix("--")
                .ok_or_else(|| format!("unexpected argument: {}", args[i]))?;
            let value = args
                .get(i + 1)
                .ok_or_else(|| format!("--{key} needs a value"))?;
            map.insert(key.to_string(), value.clone());
            i += 2;
        }
        Ok(Opts { map })
    }
    fn get(&self, key: &str) -> Result<&str, String> {
        self.map
            .get(key)
            .map(String::as_str)
            .ok_or_else(|| format!("--{key} is required"))
    }
    fn opt(&self, key: &str) -> Option<&str> {
        self.map.get(key).map(String::as_str)
    }
}

fn load_config(path: &str) -> Result<BTreeMap<String, ServerConfig>, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("read config {path}: {e}"))?;
    parse_config(&text)
}

fn btrfs(args: &[&str]) -> Result<(), String> {
    let out = Command::new("btrfs")
        .args(args)
        .output()
        .map_err(|e| format!("run btrfs: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "btrfs {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

/// Is `path` a btrfs subvolume root? `btrfs subvolume show`
/// cannot answer this for an unprivileged user (it fails with
/// EPERM searching the B-tree even on the caller's own
/// subvolumes — verified firsthand on primo, 2026-12-14), so
/// the test is the two signals that do work unprivileged: the
/// subvolume-root inode number (256, BTRFS_FIRST_FREE_OBJECTID)
/// or a successful `btrfs property get`.
fn is_subvolume(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    if let Ok(md) = std::fs::metadata(path) {
        if md.ino() == 256 {
            return true;
        }
    }
    match path.to_str() {
        Some(p) => Command::new("btrfs")
            .args(["property", "get", p, "ro"])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false),
        None => false,
    }
}

/// Ensure `path` exists as a btrfs subvolume (idempotent; a
/// plain directory is upgraded only when empty, otherwise it
/// is an error — never silently destroy).
fn ensure_subvolume(path: &Path) -> Result<(), String> {
    if path.exists() {
        if is_subvolume(path) {
            return Ok(());
        }
        // Exists but is not a subvolume: acceptable only if empty.
        let empty = std::fs::read_dir(path)
            .map_err(|e| format!("read {}: {e}", path.display()))?
            .next()
            .is_none();
        if !empty {
            return Err(format!(
                "{} exists, is not a subvolume, and is not empty",
                path.display()
            ));
        }
        std::fs::remove_dir(path).map_err(|e| format!("rmdir {}: {e}", path.display()))?;
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("mkdir: {e}"))?;
    }
    btrfs(&["subvolume", "create", path.to_str().ok_or("non-utf8 path")?])
}

fn fleet_dir(root: &Path) -> PathBuf {
    root.join("fleet")
}

fn gen_name(generation: u64) -> String {
    format!("gen-{generation:04}")
}

/// The next generation number: one past the highest existing.
fn next_generation(fleet: &Path) -> u64 {
    let mut max = 0u64;
    if let Ok(rd) = std::fs::read_dir(fleet) {
        for e in rd.flatten() {
            if let Some(n) = e
                .file_name()
                .to_str()
                .and_then(|s| s.strip_prefix("gen-"))
                .and_then(|s| s.parse::<u64>().ok())
            {
                max = max.max(n);
            }
        }
    }
    max + 1
}

/// The current-generation pointer: a plain-text file `fleet/CURRENT`
/// whose whole content is the current generation's name
/// (`gen-NNNN`). Real-path by design (estate no-symlink doctrine,
/// 2026-12-20): consumers read the file, parse the name strictly,
/// and address `fleet/gen-NNNN` as a real path. Any failure —
/// missing file, unparseable content, a named generation that
/// does not exist — is a hard error; resolution never guesses
/// (fail-closed).
fn resolve_current(fleet: &Path) -> Result<u64, String> {
    let pointer = fleet.join("CURRENT");
    let text = match std::fs::read_to_string(&pointer) {
        Ok(t) => t,
        Err(e) => {
            // A pre-redesign store carries the legacy `current`
            // symlink instead. Name it, never follow it: the
            // migration is a deliberate act, not a fallback.
            if std::fs::symlink_metadata(fleet.join("current"))
                .map(|m| m.file_type().is_symlink())
                .unwrap_or(false)
            {
                return Err(
                    "legacy `fleet/current` symlink present but no `fleet/CURRENT` file: \
                     store not migrated to the real-path pointer"
                        .to_string(),
                );
            }
            return Err(format!("read CURRENT: {e}"));
        }
    };
    let generation: u64 = text
        .trim()
        .strip_prefix("gen-")
        .and_then(|s| s.parse().ok())
        .ok_or("cannot resolve current generation")?;
    if !fleet.join(gen_name(generation)).is_dir() {
        return Err(format!(
            "current generation {} does not exist",
            gen_name(generation)
        ));
    }
    Ok(generation)
}

/// Flip the current-generation pointer to `generation`. The new
/// content is written in full to `CURRENT.tmp`, fsynced, then
/// rename(2)d over `CURRENT` — the same atomic-swap primitive the
/// old symlink flip used, on a regular file: a reader opens
/// either the complete old pointer or the complete new one,
/// never a partial write. The directory fsync after the rename
/// carries the flip across a crash. Rollback is this same call
/// with the previous generation's number.
fn flip_current(fleet: &Path, generation: u64) -> Result<(), String> {
    let tmp = fleet.join("CURRENT.tmp");
    {
        let mut f = std::fs::File::create(&tmp).map_err(|e| format!("write CURRENT.tmp: {e}"))?;
        f.write_all(format!("{}\n", gen_name(generation)).as_bytes())
            .map_err(|e| format!("write CURRENT.tmp: {e}"))?;
        f.sync_all()
            .map_err(|e| format!("fsync CURRENT.tmp: {e}"))?;
    }
    std::fs::rename(&tmp, fleet.join("CURRENT")).map_err(|e| format!("flip CURRENT: {e}"))?;
    if let Ok(dir) = std::fs::File::open(fleet) {
        let _ = dir.sync_all();
    }
    Ok(())
}

// ---------------------------------------------------------------- gen

fn cmd_gen(opts: &Opts) -> Result<i32, String> {
    let config_path = opts.get("config")?;
    let root = PathBuf::from(opts.get("root")?);
    let helper = opts
        .opt("helper")
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::current_exe().unwrap_or_else(|_| PathBuf::from("majorana")));
    let socket = opts
        .opt("socket")
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join("gate.sock"));
    let configs = load_config(config_path)?;

    let fleet = fleet_dir(&root);
    ensure_subvolume(&fleet)?;
    ensure_subvolume(&fleet.join("staging"))?;
    ensure_subvolume(&root.join("journal"))?;
    let generation = next_generation(&fleet);

    // Discovery: one thread per server (servers are independent;
    // the fleet's slowest server, not the sum, sets the pace),
    // timed per server. A slow or dead server is a named gap in
    // the catalog, never a hang and never a silent omission.
    // Results are collected by name and sorted afterwards, so
    // the catalog stays deterministic.
    let started = Instant::now();
    let enabled: Vec<(&String, &ServerConfig)> = configs
        .iter()
        .filter(|(_, cfg)| cfg.enabled != Some(false))
        .collect();
    // Bounded concurrency: spawning all ~49 servers at once
    // inflated every server's response times under CPU
    // contention (gen-2 measurement, 2026-12-14); twelve
    // workers keep the pace at the slowest server's shape
    // without the contention multiplier.
    const DISCOVERY_WORKERS: usize = 12;
    let mut discovered: Vec<(String, u128, majorana_core::catalog::ServerCatalog)> = Vec::new();
    for chunk in enabled.chunks(DISCOVERY_WORKERS) {
        let part: Vec<(String, u128, majorana_core::catalog::ServerCatalog)> =
            std::thread::scope(|scope| {
                let handles: Vec<_> = chunk
                    .iter()
                    .map(|(name, cfg)| {
                        scope.spawn(move || {
                            let t = Instant::now();
                            let sc = discover_server(name, cfg);
                            (name.to_string(), t.elapsed().as_millis(), sc)
                        })
                    })
                    .collect();
                handles
                    .into_iter()
                    .map(|h| h.join().expect("discovery thread panicked"))
                    .collect()
            });
        discovered.extend(part);
    }
    let mut catalog = Catalog::default();
    let mut timings: Vec<(String, u128, String)> = Vec::new();
    for (name, cfg) in &configs {
        if cfg.enabled == Some(false) {
            timings.push((name.clone(), 0, "disabled in config".to_string()));
        }
    }
    for (name, ms, sc) in discovered {
        timings.push((
            name,
            ms,
            format!("{} ({} tools)", sc.status, sc.tools.len()),
        ));
        catalog.servers.push(sc);
    }
    timings.sort();
    catalog.sort_deterministic();
    let discovery_ms = started.elapsed().as_millis();

    let gen_opts = GenOptions {
        helper_path: helper,
        socket_path: socket,
    };
    let staging = fleet.join("staging");
    let write_started = Instant::now();
    let report = generate(&catalog, generation, &staging, &gen_opts)?;
    let write_ms = write_started.elapsed().as_millis();

    let census = census_tree(&staging)?;
    let hash = tree_hash(&census);

    // Snapshot read-only as the generation, then flip the
    // `CURRENT` pointer file atomically (full write to a temp
    // file + fsync + rename over).
    let gen_path = fleet.join(gen_name(generation));
    btrfs(&[
        "subvolume",
        "snapshot",
        "-r",
        staging.to_str().ok_or("non-utf8")?,
        gen_path.to_str().ok_or("non-utf8")?,
    ])?;
    flip_current(&fleet, generation)?;

    // Retention: keep the newest 3 generations.
    let mut gens: Vec<u64> = Vec::new();
    if let Ok(rd) = std::fs::read_dir(&fleet) {
        for e in rd.flatten() {
            if let Some(n) = e
                .file_name()
                .to_str()
                .and_then(|s| s.strip_prefix("gen-"))
                .and_then(|s| s.parse::<u64>().ok())
            {
                gens.push(n);
            }
        }
    }
    gens.sort_unstable();
    let mut pruned = Vec::new();
    while gens.len() > 3 {
        let old = gens.remove(0);
        let p = fleet.join(gen_name(old));
        if btrfs(&["subvolume", "delete", p.to_str().ok_or("non-utf8")?]).is_ok() {
            pruned.push(old);
        }
    }

    let total_ms = started.elapsed().as_millis();
    let summary = json!({
        "generation": generation,
        "catalog_sha256": catalog.sha256(),
        "tree_hash": hash,
        "tree_files": census.len(),
        "scripts": report.scripts,
        "resources": report.resources,
        "stubs": report.stubs,
        "servers_ok": report.servers_ok,
        "servers_failed": report.servers_failed,
        "discovery_ms": discovery_ms,
        "write_ms": write_ms,
        "total_ms": total_ms,
        "pruned_generations": pruned,
        "per_server": timings.iter().map(|(n, ms, s)| json!({"server": n, "ms": ms, "status": s})).collect::<Vec<_>>(),
    });
    println!(
        "{}",
        serde_json::to_string_pretty(&summary).map_err(|e| e.to_string())?
    );
    Ok(0)
}

// ---------------------------------------------------------------- gate

struct GateState {
    configs: BTreeMap<String, ServerConfig>,
    allowlist: Allowlist,
    root: PathBuf,
    journal: Mutex<Journal>,
    sessions: Mutex<HashMap<String, Arc<Mutex<Session>>>>,
    gen_sha_cache: Mutex<HashMap<u64, String>>,
    /// Harvest step 1: the identity store file, when the gate was
    /// started with `--credentials`. The store is re-read from
    /// disk for every authenticated request, so revocation and
    /// grant changes take effect immediately.
    credentials_path: Option<PathBuf>,
}

struct Session {
    client: McpClient,
    catalog: Catalog,
}

fn peer_cred(stream: &UnixStream) -> (u32, u32) {
    let fd = stream.as_raw_fd();
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut libc::ucred as *mut libc::c_void,
            &mut len,
        )
    };
    if rc == 0 {
        (cred.uid, cred.pid as u32)
    } else {
        (u32::MAX, 0)
    }
}

fn generation_catalog_sha(state: &GateState, generation: u64) -> String {
    if generation == 0 {
        return "unknown".to_string();
    }
    let mut cache = state.gen_sha_cache.lock().unwrap();
    if let Some(s) = cache.get(&generation) {
        return s.clone();
    }
    let path = state
        .root
        .join("fleet")
        .join(gen_name(generation))
        .join("GENERATION");
    let sha = std::fs::read_to_string(&path)
        .ok()
        .and_then(|text| {
            text.lines()
                .find_map(|l| l.strip_prefix("catalog_sha256: "))
                .map(str::to_string)
        })
        .unwrap_or_else(|| "unknown".to_string());
    cache.insert(generation, sha.clone());
    sha
}

fn seat_allowlist(state: &GateState, seat: &str) -> Option<Allowlist> {
    // Seat names are generator-produced directory names; refuse
    // anything that could walk out of the seats directory.
    if seat.contains('/') || seat.contains('\\') || seat == "." || seat == ".." {
        return None;
    }
    let path = state.root.join("seats").join(seat).join("allowlist.txt");
    std::fs::read_to_string(path)
        .ok()
        .map(|t| Allowlist::parse(&t))
}

fn journal_snapshot(root: &Path, entries: u64) -> Result<PathBuf, String> {
    let src = root.join("journal");
    let dest = root.join(format!("journal-snap-{entries:06}"));
    if dest.exists() {
        return Ok(dest);
    }
    btrfs(&[
        "subvolume",
        "snapshot",
        "-r",
        src.to_str().ok_or("non-utf8")?,
        dest.to_str().ok_or("non-utf8")?,
    ])?;
    Ok(dest)
}

fn handle_request(state: &GateState, stream: &UnixStream, line: &str) -> Value {
    let (uid, pid) = peer_cred(stream);
    let req: Value = match serde_json::from_str(line) {
        Ok(v) => v,
        Err(e) => return json!({"ok": false, "error": format!("bad request JSON: {e}")}),
    };
    let action = req
        .get("action")
        .and_then(Value::as_str)
        .map(str::to_string);
    let server = match req.get("server").and_then(Value::as_str) {
        Some(s) => s,
        None if action.is_some() => "identity",
        None => "",
    };
    let tool_owned: String;
    let tool_name = match req.get("tool").and_then(Value::as_str) {
        Some(t) => t,
        None => {
            tool_owned = action.clone().unwrap_or_default();
            &tool_owned
        }
    };
    let arguments = req.get("arguments").cloned().unwrap_or(json!({}));
    let generation = req.get("generation").and_then(Value::as_u64).unwrap_or(0);
    let presented = req
        .get("schema_sha256")
        .and_then(Value::as_str)
        .map(str::to_string);
    let seat = req.get("seat").and_then(Value::as_str).map(str::to_string);
    let catalog_sha = generation_catalog_sha(state, generation);
    let args_sha = majorana_core::catalog::sha256_hex(
        majorana_core::catalog::canonical_json(&arguments).as_bytes(),
    );

    let mut entry = JournalEntry {
        ts: now_ts(),
        generation,
        catalog_sha256: catalog_sha,
        caller_uid: uid,
        caller_pid: pid,
        seat: seat.clone(),
        actor_identity: None,
        actor_credential: None,
        server: server.to_string(),
        tool: tool_name.to_string(),
        args_sha256: args_sha,
        decision: String::new(),
        result: "not-run".to_string(),
        duration_ms: 0,
    };
    let started = Instant::now();

    let finish = |entry: &mut JournalEntry, response: Value| -> Value {
        entry.duration_ms = started.elapsed().as_millis() as u64;
        let mut journal = state.journal.lock().unwrap();
        if let Err(e) = journal.append(entry) {
            eprintln!("majorana gate: journal append failed: {e}");
        } else if journal.entries_written() % 50 == 0 {
            let n = journal.entries_written();
            drop(journal);
            if let Err(e) = journal_snapshot(&state.root, n) {
                eprintln!("majorana gate: journal snapshot failed: {e}");
            }
        }
        response
    };

    // Harvest step 1: credential authentication, when the gate
    // runs with a credential store. The store is re-read from
    // disk here, per request, so revocation and grant changes
    // are effective immediately. Authentication failure is one
    // generic denial at this surface — which part failed
    // (unknown id, bad secret, revoked, expired) stays inside
    // the core, so the gate is not an oracle for it. Attribution
    // is written from the credential record, never from request
    // fields: a request claiming another identity in a free
    // field is journaled under the credential holder.
    let mut identity_ctx: Option<(IdentityStore, Actor)> = None;
    if let Some(path) = &state.credentials_path {
        let authenticated = IdentityStore::load(path)
            .map_err(|e| e.to_string())
            .and_then(|store| {
                let credential_id = req
                    .get("credential_id")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let secret = req
                    .get("credential_secret")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                store
                    .authenticate(credential_id, secret, now_ts())
                    .map(|actor| (store, actor))
                    .map_err(|e| e.to_string())
            });
        match authenticated {
            Ok((store, actor)) => {
                entry.actor_identity = Some(actor.identity.clone());
                entry.actor_credential = Some(actor.credential_id.clone());
                identity_ctx = Some((store, actor));
            }
            Err(_) => {
                entry.decision = "deny: authentication failed".to_string();
                return finish(
                    &mut entry,
                    json!({"ok": false, "error": "gate denied: authentication failed"}),
                );
            }
        }
    }

    // Identity actions (propose / approve / reject) are served
    // from the store, not from a server session.
    if let Some(action_name) = &action {
        return handle_identity_action(state, action_name, &req, identity_ctx, &mut entry, &finish);
    }

    let cfg = match state.configs.get(server) {
        Some(c) if c.enabled != Some(false) => c.clone(),
        _ => {
            entry.decision = format!("deny: unknown server {server}");
            return finish(
                &mut entry,
                json!({"ok": false, "error": format!("unknown server: {server}")}),
            );
        }
    };

    // Get or create the session (spawn + fresh catalog).
    let session = {
        let mut sessions = state.sessions.lock().unwrap();
        match sessions.get(server) {
            Some(s) => s.clone(),
            None => {
                let built = (|| -> Result<Session, String> {
                    let mut client = McpClient::spawn(&cfg)?;
                    client.discover()?;
                    let tools = client.tools_list()?;
                    let mut cat = Catalog::default();
                    cat.servers.push(majorana_core::catalog::ServerCatalog {
                        name: server.to_string(),
                        status: "ok".to_string(),
                        server_info: None,
                        tools,
                        resources: Vec::new(),
                        resource_bytes: Default::default(),
                        stubbed: Vec::new(),
                    });
                    Ok(Session {
                        client,
                        catalog: cat,
                    })
                })();
                match built {
                    Ok(s) => {
                        let arc = Arc::new(Mutex::new(s));
                        sessions.insert(server.to_string(), arc.clone());
                        arc
                    }
                    Err(e) => {
                        entry.decision = format!("deny: server unavailable: {e}");
                        return finish(
                            &mut entry,
                            json!({"ok": false, "error": format!("server unavailable: {e}")}),
                        );
                    }
                }
            }
        }
    };

    let mut session = session.lock().unwrap();
    let tool = match session.catalog.find_tool(server, tool_name) {
        Some(t) => t.clone(),
        None => {
            entry.decision = format!("deny: unknown tool {server}/{tool_name}");
            return finish(
                &mut entry,
                json!({"ok": false, "error": format!("unknown tool: {server}/{tool_name}")}),
            );
        }
    };

    // Grant check (harvest step 1): with a credential store
    // configured, the authenticated identity must hold a grant
    // on this call's namespace — the server name — Read for a
    // read-only tool, Write for a write-shaped one. No grant
    // record, no access: the default is deny.
    if let Some((store, actor)) = &identity_ctx {
        let permission = if tool.annotations.is_read_only() {
            Permission::Read
        } else {
            Permission::Write
        };
        if let Err(e) = store.require(actor, server, permission) {
            entry.decision = format!("deny: {e}");
            return finish(
                &mut entry,
                json!({"ok": false, "error": format!("gate denied: {e}")}),
            );
        }
    }

    let seat_al = seat.as_deref().and_then(|s| seat_allowlist(state, s));
    if seat.is_some() && seat_al.is_none() {
        entry.decision = "deny: unknown seat".to_string();
        return finish(&mut entry, json!({"ok": false, "error": "unknown seat"}));
    }

    match decide(
        server,
        &tool,
        presented.as_deref(),
        &state.allowlist,
        seat_al.as_ref(),
    ) {
        Decision::Deny(why) => {
            entry.decision = format!("deny: {why}");
            finish(
                &mut entry,
                json!({"ok": false, "error": format!("gate denied: {why}")}),
            )
        }
        Decision::Allow => {
            entry.decision = "allow".to_string();
            match session.client.tools_call(tool_name, arguments) {
                Ok(result) => {
                    let is_error = result
                        .get("isError")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    entry.result = if is_error {
                        "error: tool reported isError".to_string()
                    } else {
                        "ok".to_string()
                    };
                    finish(
                        &mut entry,
                        json!({"ok": true, "is_error": is_error, "result": result}),
                    )
                }
                Err(e) => {
                    entry.result = format!("error: {e}");
                    finish(
                        &mut entry,
                        json!({"ok": false, "error": format!("tool call failed: {e}")}),
                    )
                }
            }
        }
    }
}

fn save_identity(state: &GateState, store: &IdentityStore) -> Result<(), String> {
    match &state.credentials_path {
        Some(path) => store.save(path).map_err(|e| e.to_string()),
        None => Err("no credential store configured".to_string()),
    }
}

/// Serve one identity action (`propose`, `approve`, `reject`)
/// against the gate's credential store. The actor is the
/// authenticated credential from `handle_request`; the store
/// mutation is saved before the response is journaled, so a
/// reported decision is a persisted decision.
fn handle_identity_action<F>(
    state: &GateState,
    action: &str,
    req: &Value,
    identity_ctx: Option<(IdentityStore, Actor)>,
    entry: &mut JournalEntry,
    finish: &F,
) -> Value
where
    F: Fn(&mut JournalEntry, Value) -> Value,
{
    let (mut store, actor) = match identity_ctx {
        Some(ctx) => ctx,
        None => {
            entry.decision = "deny: identity action without a credential store".to_string();
            return finish(
                entry,
                json!({"ok": false, "error": "gate denied: identity actions require the gate to run with --credentials"}),
            );
        }
    };
    let deny = |entry: &mut JournalEntry, why: String| -> Value {
        entry.decision = format!("deny: {why}");
        finish(
            entry,
            json!({"ok": false, "error": format!("gate denied: {why}")}),
        )
    };
    let allow = |entry: &mut JournalEntry, store: &IdentityStore, proposal: &Value| -> Value {
        if let Err(e) = save_identity(state, store) {
            entry.decision = format!("deny: {e}");
            return finish(
                entry,
                json!({"ok": false, "error": format!("gate denied: {e}")}),
            );
        }
        entry.decision = "allow".to_string();
        entry.result = "ok".to_string();
        finish(entry, json!({"ok": true, "proposal": proposal}))
    };
    match action {
        "propose" => {
            let namespace = req.get("namespace").and_then(Value::as_str).unwrap_or("");
            let content = req
                .get("content_sha256")
                .and_then(Value::as_str)
                .unwrap_or("");
            match store.propose(&actor, namespace, content, now_ts()) {
                Ok(p) => allow(
                    entry,
                    &store,
                    &serde_json::to_value(&p).unwrap_or(Value::Null),
                ),
                Err(e) => deny(entry, e.to_string()),
            }
        }
        "approve" | "reject" => {
            let proposal_id = req.get("proposal_id").and_then(Value::as_u64).unwrap_or(0);
            let supplied = req
                .get("maintainer")
                .and_then(Value::as_str)
                .or_else(|| req.get("reviewer").and_then(Value::as_str));
            match store.decide_proposal(
                &actor,
                proposal_id,
                action == "approve",
                supplied,
                now_ts(),
            ) {
                Ok(p) => allow(
                    entry,
                    &store,
                    &serde_json::to_value(&p).unwrap_or(Value::Null),
                ),
                Err(e) => deny(entry, e.to_string()),
            }
        }
        _ => deny(entry, format!("unknown identity action {action}")),
    }
}

fn cmd_gate(opts: &Opts) -> Result<i32, String> {
    let configs = load_config(opts.get("config")?)?;
    let root = PathBuf::from(opts.get("root")?);
    let socket = opts
        .opt("socket")
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join("gate.sock"));
    let allowlist_path = opts
        .opt("allowlist")
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join("allowlist.txt"));
    let allowlist = std::fs::read_to_string(&allowlist_path)
        .map(|t| Allowlist::parse(&t))
        .unwrap_or_default();
    let credentials_path = opts.opt("credentials").map(PathBuf::from);
    if let Some(path) = &credentials_path {
        // Fail closed (harvest A9): a gate that cannot load its
        // credential store does not start.
        IdentityStore::load(path).map_err(|e| format!("credentials: {e}"))?;
    }
    let journal = Journal::open(&root.join("journal"))?;
    let state = Arc::new(GateState {
        configs,
        allowlist,
        root: root.clone(),
        journal: Mutex::new(journal),
        sessions: Mutex::new(HashMap::new()),
        gen_sha_cache: Mutex::new(HashMap::new()),
        credentials_path,
    });
    let _ = std::fs::remove_file(&socket);
    let listener =
        UnixListener::bind(&socket).map_err(|e| format!("bind {}: {e}", socket.display()))?;
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("chmod socket: {e}"))?;
    eprintln!("majorana gate: listening on {}", socket.display());
    for conn in listener.incoming() {
        match conn {
            Ok(stream) => {
                let state = state.clone();
                std::thread::spawn(move || {
                    let _ = serve_conn(&state, stream);
                });
            }
            Err(e) => eprintln!("majorana gate: accept failed: {e}"),
        }
    }
    Ok(0)
}

fn serve_conn(state: &GateState, mut stream: UnixStream) -> Result<(), String> {
    let mut reader = BufReader::new(stream.try_clone().map_err(|e| e.to_string())?);
    let mut line = String::new();
    // Bounded read: one request line, at most 8 MiB.
    let mut limited = reader.by_ref().take(8 * 1024 * 1024);
    limited
        .read_line(&mut line)
        .map_err(|e| format!("read request: {e}"))?;
    let response = handle_request(state, &stream, &line);
    let mut out = serde_json::to_string(&response).map_err(|e| e.to_string())?;
    out.push('\n');
    stream
        .write_all(out.as_bytes())
        .map_err(|e| format!("write response: {e}"))?;
    Ok(())
}

// ---------------------------------------------------------------- call

/// Render an MCP tools/call result the way the review describes
/// mcpfs doing it: structuredContent if present, else a single
/// text block verbatim, else the content as JSON.
fn render_result(result: &Value) -> String {
    if let Some(sc) = result.get("structuredContent") {
        return serde_json::to_string_pretty(sc).unwrap_or_default();
    }
    if let Some(content) = result.get("content").and_then(Value::as_array) {
        if content.len() == 1
            && let Some(text) = content[0].get("text").and_then(Value::as_str)
        {
            return text.to_string();
        }
        return serde_json::to_string_pretty(&Value::Array(content.clone())).unwrap_or_default();
    }
    serde_json::to_string_pretty(result).unwrap_or_default()
}

fn socket_request(socket: &Path, request: &Value) -> Result<Value, String> {
    let mut stream =
        UnixStream::connect(socket).map_err(|e| format!("connect {}: {e}", socket.display()))?;
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(180)))
        .map_err(|e| e.to_string())?;
    let mut line = serde_json::to_string(request).map_err(|e| e.to_string())?;
    line.push('\n');
    stream
        .write_all(line.as_bytes())
        .map_err(|e| format!("write request: {e}"))?;
    let mut reader = BufReader::new(stream);
    let mut response = String::new();
    reader
        .read_line(&mut response)
        .map_err(|e| format!("read response: {e}"))?;
    serde_json::from_str(&response).map_err(|e| format!("bad gate response: {e}"))
}

fn cmd_call(args: &[String]) -> Result<i32, String> {
    // Parse our own options up to `--`; everything after is the
    // user's tool-argument payload.
    let mut opts_map: BTreeMap<String, String> = BTreeMap::new();
    let mut payload: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--" {
            payload = args[i + 1..].to_vec();
            break;
        }
        let key = args[i]
            .strip_prefix("--")
            .ok_or_else(|| format!("unexpected argument: {}", args[i]))?;
        let value = args
            .get(i + 1)
            .ok_or_else(|| format!("--{key} needs a value"))?;
        opts_map.insert(key.to_string(), value.clone());
        i += 2;
    }
    let need = |k: &str| -> Result<String, String> {
        opts_map
            .get(k)
            .cloned()
            .ok_or_else(|| format!("--{k} is required"))
    };
    let socket = PathBuf::from(need("socket")?);
    let arguments: Value = if payload.is_empty() {
        let mut input = String::new();
        std::io::stdin()
            .read_to_string(&mut input)
            .map_err(|e| format!("read stdin: {e}"))?;
        let input = input.trim();
        if input.is_empty() {
            json!({})
        } else {
            serde_json::from_str(input)
                .map_err(|e| format!("arguments are not a JSON object: {e}"))?
        }
    } else if payload.len() == 1 {
        serde_json::from_str(&payload[0])
            .map_err(|e| format!("argument is not a JSON object: {e}"))?
    } else {
        return Err("pass the tool arguments as ONE JSON object argument, or on stdin".to_string());
    };
    if !arguments.is_object() {
        return Err("tool arguments must be a JSON object".to_string());
    }
    let mut request = json!({
        "server": need("server")?,
        "tool": need("tool")?,
        "arguments": arguments,
        "generation": need("generation")?.parse::<u64>().map_err(|e| e.to_string())?,
        "schema_sha256": need("schema-sha256")?,
    });
    if let Some(seat) = opts_map.get("seat") {
        request["seat"] = json!(seat);
    }
    // Harvest step 1: present the operator's credential, when
    // one is in the environment (never argv — secrets do not
    // ride command lines).
    if let Ok(credential_id) = std::env::var("MAJORANA_CREDENTIAL_ID")
        && let Ok(credential_secret) = std::env::var("MAJORANA_CREDENTIAL_SECRET")
    {
        request["credential_id"] = json!(credential_id);
        request["credential_secret"] = json!(credential_secret);
    }
    let response = socket_request(&socket, &request)?;
    if response.get("ok").and_then(Value::as_bool) == Some(true) {
        let result = response.get("result").cloned().unwrap_or(Value::Null);
        println!("{}", render_result(&result));
        let is_error = response
            .get("is_error")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        Ok(if is_error { 1 } else { 0 })
    } else {
        eprintln!(
            "{}",
            response
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("gate error")
        );
        Ok(1)
    }
}

// ---------------------------------------------------------------- seat

fn cmd_seat(opts: &Opts) -> Result<i32, String> {
    let root = PathBuf::from(opts.get("root")?);
    let name = opts.get("name")?;
    if name.contains('/') || name.contains('\\') || name == "." || name == ".." {
        return Err("seat name must be a single path component".to_string());
    }
    let allowlist_text = std::fs::read_to_string(opts.get("allowlist")?)
        .map_err(|e| format!("read allowlist: {e}"))?;
    let allowlist = Allowlist::parse(&allowlist_text);
    let fleet = fleet_dir(&root);
    let generation: u64 = match opts.opt("generation") {
        Some(g) => g
            .parse()
            .map_err(|e: std::num::ParseIntError| e.to_string())?,
        None => resolve_current(&fleet)?,
    };
    let src = fleet.join(gen_name(generation));
    let seats_dir = root.join("seats");
    std::fs::create_dir_all(&seats_dir).map_err(|e| format!("mkdir seats: {e}"))?;
    let dest = seats_dir.join(name);
    if dest.exists() {
        return Err(format!("seat already exists: {}", dest.display()));
    }
    btrfs(&[
        "subvolume",
        "snapshot",
        src.to_str().ok_or("non-utf8")?,
        dest.to_str().ok_or("non-utf8")?,
    ])?;

    // The seat's own allowlist lives inside the seat root; the
    // gate reads it from here (never from the caller's word).
    std::fs::write(dest.join("allowlist.txt"), &allowlist_text)
        .map_err(|e| format!("write seat allowlist: {e}"))?;

    // Load the generation's catalog to know what to remove.
    let catalog_text = std::fs::read_to_string(src.join("catalog.json"))
        .map_err(|e| format!("read generation catalog: {e}"))?;
    let mut catalog: Catalog =
        serde_json::from_str(&catalog_text).map_err(|e| format!("catalog decode: {e}"))?;

    let mut collisions: BTreeSet<String> = BTreeSet::new();
    {
        let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
        for s in &catalog.servers {
            for t in &s.tools {
                *counts.entry(t.name.as_str()).or_default() += 1;
            }
        }
        for (k, n) in counts {
            if n > 1 {
                collisions.insert(k.to_string());
            }
        }
    }

    let mut removed = 0u64;
    let mut kept = 0u64;
    for server in &mut catalog.servers {
        server.tools.retain(|tool| {
            if allowlist.contains(&server.name, &tool.name) {
                kept += 1;
                true
            } else {
                removed += 1;
                false
            }
        });
    }
    // Remove the disallowed scripts from the clone (absence is
    // the outer wall), using the FULL catalog's names.
    let full: Catalog = serde_json::from_str(&catalog_text).map_err(|e| e.to_string())?;
    for server in &full.servers {
        for tool in &server.tools {
            if allowlist.contains(&server.name, &tool.name) {
                continue;
            }
            let per_server = dest
                .join("servers")
                .join(name_component(&server.name))
                .join("tools")
                .join(name_component(&tool.name));
            if per_server.exists() {
                let _ =
                    std::fs::set_permissions(&per_server, std::fs::Permissions::from_mode(0o700));
                std::fs::remove_file(&per_server)
                    .map_err(|e| format!("remove {}: {e}", per_server.display()))?;
            }
            let merged = dest.join("tools").join(merged_tool_filename(
                &server.name,
                &tool.name,
                &collisions,
            ));
            if merged.exists() {
                let _ = std::fs::set_permissions(&merged, std::fs::Permissions::from_mode(0o700));
                let _ = std::fs::remove_file(&merged);
            }
        }
    }
    // The seat's catalog.json names only what the seat may see.
    catalog.sort_deterministic();
    let filtered = catalog.canonical_json();
    let cj = dest.join("catalog.json");
    let _ = std::fs::set_permissions(&cj, std::fs::Permissions::from_mode(0o600));
    std::fs::write(&cj, filtered).map_err(|e| format!("write seat catalog: {e}"))?;
    std::fs::set_permissions(&cj, std::fs::Permissions::from_mode(0o400))
        .map_err(|e| format!("chmod seat catalog: {e}"))?;

    // Bake the seat name into the surviving scripts.
    let helper = std::env::current_exe().map_err(|e| e.to_string())?;
    let gen_opts = GenOptions {
        helper_path: helper,
        socket_path: root.join("gate.sock"),
    };
    let rewritten = rewrite_scripts_for_seat(&dest, &full, generation, name, &gen_opts)?;

    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "seat": name,
            "generation": generation,
            "tools_kept": kept,
            "tools_removed": removed,
            "scripts_rewritten": rewritten,
            "path": dest.to_string_lossy(),
        }))
        .map_err(|e| e.to_string())?
    );
    Ok(0)
}

// ---------------------------------------------------------------- bench / census / direct

fn median(mut samples: Vec<u128>) -> u128 {
    samples.sort_unstable();
    if samples.is_empty() {
        return 0;
    }
    samples[samples.len() / 2]
}

fn cmd_bench(opts: &Opts) -> Result<i32, String> {
    let configs = load_config(opts.get("config")?)?;
    let root = PathBuf::from(opts.get("root")?);
    let server = opts.get("server")?;
    let tool = opts.get("tool")?;
    let arguments: Value =
        serde_json::from_str(opts.get("args")?).map_err(|e| format!("--args is not JSON: {e}"))?;
    let n: usize = opts
        .opt("n")
        .unwrap_or("15")
        .parse()
        .map_err(|e: std::num::ParseIntError| e.to_string())?;
    let cfg = configs
        .get(server)
        .ok_or(format!("unknown server {server}"))?;

    // Direct path: one warm stdio session, calls timed.
    let mut client = McpClient::spawn(cfg)?;
    client.discover()?;
    let tools = client.tools_list()?;
    let tool_def = tools
        .iter()
        .find(|t| t.name == tool)
        .ok_or(format!("unknown tool {server}/{tool}"))?
        .clone();
    let mut direct_samples = Vec::new();
    for _ in 0..n {
        let t = Instant::now();
        client.tools_call(tool, arguments.clone())?;
        direct_samples.push(t.elapsed().as_micros());
    }
    let direct_us = median(direct_samples);

    // Gate path: the same request the generated scripts make,
    // through the socket, against the gate's warm session. One
    // warm-up call first so both paths measure warm sessions.
    let generation: u64 = resolve_current(&root.join("fleet"))?;
    let request = json!({
        "server": server,
        "tool": tool,
        "arguments": arguments,
        "generation": generation,
        "schema_sha256": tool_def.schema_sha256(),
    });
    let socket = root.join("gate.sock");
    let warm = socket_request(&socket, &request)?;
    if warm.get("ok").and_then(Value::as_bool) != Some(true) {
        return Err(format!("gate warm-up failed: {warm}"));
    }
    let mut gate_samples = Vec::new();
    for _ in 0..n {
        let t = Instant::now();
        let resp = socket_request(&socket, &request)?;
        if resp.get("ok").and_then(Value::as_bool) != Some(true) {
            return Err(format!("gate call failed: {resp}"));
        }
        gate_samples.push(t.elapsed().as_micros());
    }
    let gate_us = median(gate_samples);
    let overhead_us = gate_us as i128 - direct_us as i128;
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "server": server,
            "tool": tool,
            "n": n,
            "direct_median_us": direct_us,
            "gate_median_us": gate_us,
            "overhead_us": overhead_us,
            "overhead_ms": (overhead_us as f64) / 1000.0,
            "bar_ms": 50,
            "pass": overhead_us < 50_000,
        }))
        .map_err(|e| e.to_string())?
    );
    Ok(0)
}

fn cmd_census(opts: &Opts) -> Result<i32, String> {
    let root = PathBuf::from(opts.get("root")?);
    let generation: u64 = match opts.opt("generation") {
        Some(g) => g
            .parse()
            .map_err(|e: std::num::ParseIntError| e.to_string())?,
        None => resolve_current(&root.join("fleet"))?,
    };
    let path = root.join("fleet").join(gen_name(generation));
    let census = census_tree(&path)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "generation": generation,
            "files": census.len(),
            "tree_hash": tree_hash(&census),
        }))
        .map_err(|e| e.to_string())?
    );
    Ok(0)
}

fn cmd_journal_snapshot(opts: &Opts) -> Result<i32, String> {
    let root = PathBuf::from(opts.get("root")?);
    let entries = read_entries(&root.join("journal").join("invocations.jsonl"))
        .map(|v| v.len() as u64)
        .unwrap_or(0);
    let dest = journal_snapshot(&root, entries)?;
    println!(
        "{}",
        json!({"snapshot": dest.to_string_lossy(), "entries": entries})
    );
    Ok(0)
}

fn cmd_direct_call(opts: &Opts) -> Result<i32, String> {
    let configs = load_config(opts.get("config")?)?;
    let server = opts.get("server")?;
    let cfg = configs
        .get(server)
        .ok_or(format!("unknown server {server}"))?;
    let arguments: Value =
        serde_json::from_str(opts.get("args")?).map_err(|e| format!("--args is not JSON: {e}"))?;
    let mut client = McpClient::spawn(cfg)?;
    client.discover()?;
    let result = client.tools_call(opts.get("tool")?, arguments)?;
    println!("{}", render_result(&result));
    Ok(0)
}

fn cmd_direct_read(opts: &Opts) -> Result<i32, String> {
    let configs = load_config(opts.get("config")?)?;
    let server = opts.get("server")?;
    let cfg = configs
        .get(server)
        .ok_or(format!("unknown server {server}"))?;
    let mut client = McpClient::spawn(cfg)?;
    client.discover()?;
    let bytes = client.resources_read(opts.get("uri")?)?;
    std::io::stdout()
        .write_all(&bytes)
        .map_err(|e| format!("write stdout: {e}"))?;
    Ok(0)
}

// ---------------------------------------------------------------- id

fn id_usage() -> String {
    "usage: majorana id <bootstrap|mint|revoke|grant|revoke-grant|list|propose|approve|reject|proposals> --store <path> [options]".to_string()
}

/// The acting credential for `id` administration comes from the
/// environment, never argv: MAJORANA_CREDENTIAL_ID +
/// MAJORANA_CREDENTIAL_SECRET.
fn env_actor(store: &IdentityStore) -> Result<Actor, String> {
    let credential_id = std::env::var("MAJORANA_CREDENTIAL_ID")
        .map_err(|_| "MAJORANA_CREDENTIAL_ID is not set".to_string())?;
    let secret = std::env::var("MAJORANA_CREDENTIAL_SECRET")
        .map_err(|_| "MAJORANA_CREDENTIAL_SECRET is not set".to_string())?;
    store
        .authenticate(&credential_id, &secret, now_ts())
        .map_err(|e| e.to_string())
}

fn print_json(value: &Value) -> Result<i32, String> {
    println!(
        "{}",
        serde_json::to_string_pretty(value).map_err(|e| e.to_string())?
    );
    Ok(0)
}

fn load_store(path: &Path) -> Result<IdentityStore, String> {
    IdentityStore::load(path).map_err(|e| e.to_string())
}

fn save_store(store: &IdentityStore, path: &Path) -> Result<(), String> {
    store.save(path).map_err(|e| e.to_string())
}

fn cmd_id(args: &[String]) -> Result<i32, String> {
    let (sub, rest) = args.split_first().ok_or_else(id_usage)?;
    let opts = Opts::parse(rest)?;
    let store_path = PathBuf::from(opts.get("store")?);
    let sub_name = sub.as_str();
    match sub_name {
        "bootstrap" => {
            let mut store = if store_path.exists() {
                load_store(&store_path)?
            } else {
                IdentityStore::default()
            };
            let identity = opts.get("identity")?;
            let credential_id = opts
                .opt("credential-id")
                .map(str::to_string)
                .unwrap_or_else(|| format!("{identity}-admin"));
            let minted = store
                .mint(
                    None,
                    MintSpec {
                        credential_id,
                        identity: identity.to_string(),
                        label: opts.opt("label").unwrap_or("bootstrap").to_string(),
                        role: Role::Admin,
                        expires_ts: None,
                    },
                    now_ts(),
                )
                .map_err(|e| e.to_string())?;
            save_store(&store, &store_path)?;
            print_json(&json!({
                "credential_id": minted.record.credential_id,
                "identity": minted.record.identity,
                "role": "admin",
                "secret": minted.secret_hex,
                "note": "the secret is shown once, here; the store holds only its hash",
            }))
        }
        "mint" => {
            let mut store = load_store(&store_path)?;
            let actor = env_actor(&store)?;
            let identity = opts.get("identity")?;
            let credential_id = opts
                .opt("credential-id")
                .map(str::to_string)
                .unwrap_or_else(|| format!("{identity}-1"));
            let expires_ts = opts
                .opt("expires-ts")
                .map(|v| v.parse::<f64>())
                .transpose()
                .map_err(|e: std::num::ParseFloatError| e.to_string())?;
            let minted = store
                .mint(
                    Some(&actor),
                    MintSpec {
                        credential_id,
                        identity: identity.to_string(),
                        label: opts.opt("label").unwrap_or("key").to_string(),
                        role: Role::parse(opts.get("role")?).map_err(|e| e.to_string())?,
                        expires_ts,
                    },
                    now_ts(),
                )
                .map_err(|e| e.to_string())?;
            save_store(&store, &store_path)?;
            print_json(&json!({
                "credential_id": minted.record.credential_id,
                "identity": minted.record.identity,
                "role": minted.record.role.as_str(),
                "secret": minted.secret_hex,
                "note": "the secret is shown once, here; the store holds only its hash",
            }))
        }
        "revoke" => {
            let mut store = load_store(&store_path)?;
            let actor = env_actor(&store)?;
            let credential_id = opts.get("credential-id")?;
            store
                .revoke(&actor, credential_id)
                .map_err(|e| e.to_string())?;
            save_store(&store, &store_path)?;
            print_json(&json!({"revoked": credential_id}))
        }
        "grant" | "revoke-grant" => {
            let mut store = load_store(&store_path)?;
            let actor = env_actor(&store)?;
            let identity = opts.get("identity")?;
            let namespace = opts.get("namespace")?;
            let permission =
                Permission::parse(opts.get("permission")?).map_err(|e| e.to_string())?;
            if sub_name == "grant" {
                store
                    .grant(&actor, identity, namespace, permission)
                    .map_err(|e| e.to_string())?;
            } else {
                store
                    .revoke_grant(&actor, identity, namespace, permission)
                    .map_err(|e| e.to_string())?;
            }
            save_store(&store, &store_path)?;
            print_json(&json!({
                "identity": identity,
                "namespace": namespace,
                "permission": permission.as_str(),
                "granted": sub_name == "grant",
            }))
        }
        "list" => {
            let store = load_store(&store_path)?;
            let credentials: Vec<Value> = store
                .credentials
                .iter()
                .map(|c| {
                    json!({
                        "credential_id": c.credential_id,
                        "identity": c.identity,
                        "label": c.label,
                        "role": c.role.as_str(),
                        "revoked": c.revoked,
                        "expires_ts": c.expires_ts,
                        "secret_sha256_prefix": c.secret_sha256.chars().take(12).collect::<String>(),
                    })
                })
                .collect();
            let grants: Vec<Value> = store
                .grants
                .iter()
                .map(|g| {
                    json!({
                        "identity": g.identity,
                        "namespace": g.namespace,
                        "permissions": g.permissions.iter().map(|p| p.as_str()).collect::<Vec<_>>(),
                    })
                })
                .collect();
            print_json(&json!({
                "credentials": credentials,
                "grants": grants,
                "proposals": store.proposals.len(),
            }))
        }
        "propose" => {
            let mut store = load_store(&store_path)?;
            let actor = env_actor(&store)?;
            let proposal = store
                .propose(
                    &actor,
                    opts.get("namespace")?,
                    opts.get("content-sha256")?,
                    now_ts(),
                )
                .map_err(|e| e.to_string())?;
            save_store(&store, &store_path)?;
            print_json(&serde_json::to_value(&proposal).map_err(|e| e.to_string())?)
        }
        "approve" | "reject" => {
            let mut store = load_store(&store_path)?;
            let actor = env_actor(&store)?;
            let proposal_id: u64 = opts
                .get("proposal-id")?
                .parse()
                .map_err(|e: std::num::ParseIntError| e.to_string())?;
            let proposal = store
                .decide_proposal(
                    &actor,
                    proposal_id,
                    sub_name == "approve",
                    opts.opt("maintainer"),
                    now_ts(),
                )
                .map_err(|e| e.to_string())?;
            save_store(&store, &store_path)?;
            print_json(&serde_json::to_value(&proposal).map_err(|e| e.to_string())?)
        }
        "proposals" => {
            let store = load_store(&store_path)?;
            print_json(&serde_json::to_value(&store.proposals).map_err(|e| e.to_string())?)
        }
        _ => Err(id_usage()),
    }
}

// ---------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::{flip_current, resolve_current};
    use std::path::PathBuf;

    fn temp_fleet(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("majorana-current-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn make_gen(fleet: &std::path::Path, n: u64) {
        std::fs::create_dir_all(fleet.join(super::gen_name(n))).unwrap();
    }

    #[test]
    fn flip_then_resolve_round_trip() {
        let fleet = temp_fleet("roundtrip");
        make_gen(&fleet, 7);
        flip_current(&fleet, 7).unwrap();
        assert_eq!(resolve_current(&fleet).unwrap(), 7);
        // The pointer is a regular file, never a symlink.
        let md = std::fs::symlink_metadata(fleet.join("CURRENT")).unwrap();
        assert!(md.file_type().is_file());
        assert!(!fleet.join("CURRENT.tmp").exists());
    }

    #[test]
    fn flip_over_flip_and_roll_back() {
        let fleet = temp_fleet("roll");
        make_gen(&fleet, 1);
        make_gen(&fleet, 2);
        flip_current(&fleet, 1).unwrap();
        flip_current(&fleet, 2).unwrap();
        assert_eq!(resolve_current(&fleet).unwrap(), 2);
        // Rollback is the same flip with the previous number.
        flip_current(&fleet, 1).unwrap();
        assert_eq!(resolve_current(&fleet).unwrap(), 1);
    }

    #[test]
    fn missing_pointer_is_an_error() {
        let fleet = temp_fleet("missing");
        assert!(resolve_current(&fleet).is_err());
    }

    #[test]
    fn corrupt_pointer_is_an_error() {
        let fleet = temp_fleet("corrupt");
        std::fs::write(fleet.join("CURRENT"), "gen-x\n").unwrap();
        assert!(resolve_current(&fleet).is_err());
        std::fs::write(fleet.join("CURRENT"), "").unwrap();
        assert!(resolve_current(&fleet).is_err());
    }

    #[test]
    fn dangling_generation_is_an_error() {
        let fleet = temp_fleet("dangling");
        std::fs::write(fleet.join("CURRENT"), "gen-0009\n").unwrap();
        let err = resolve_current(&fleet).unwrap_err();
        assert!(err.contains("does not exist"), "got: {err}");
    }

    #[test]
    fn legacy_symlink_without_pointer_names_the_migration() {
        let fleet = temp_fleet("legacy");
        make_gen(&fleet, 3);
        std::os::unix::fs::symlink("gen-0003", fleet.join("current")).unwrap();
        let err = resolve_current(&fleet).unwrap_err();
        assert!(err.contains("not migrated"), "got: {err}");
    }
}
