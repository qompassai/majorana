//! End-to-end: fixture servers -> discovery -> generation ->
//! generated scripts -> gate socket -> journal. Exercises the
//! whole surface except the btrfs snapshot mechanics (those are
//! exercised by the acceptance run on primo, where the fleet
//! root lives on a real btrfs pool; the generator and gate are
//! filesystem-agnostic below the snapshot layer).

use majorana_core::catalog::{Catalog, parse_config};
use majorana_core::generate::{GenOptions, generate};
use majorana_core::journal::read_entries;
use majorana_core::mcp::discover_server;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

fn fixture_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("fixture_mcp_server.py")
}

fn temp_root(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("majorana-e2e-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

struct GateProc(Child);
impl Drop for GateProc {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn socket_request(socket: &Path, request: &serde_json::Value) -> serde_json::Value {
    let mut stream = UnixStream::connect(socket).expect("connect gate");
    let mut line = serde_json::to_string(request).unwrap();
    line.push('\n');
    stream.write_all(line.as_bytes()).unwrap();
    let mut reader = BufReader::new(stream);
    let mut response = String::new();
    reader.read_line(&mut response).unwrap();
    serde_json::from_str(&response).expect("gate response JSON")
}

#[test]
fn full_pipeline() {
    let root = temp_root("pipe");
    let majorana_bin = env!("CARGO_BIN_EXE_majorana");
    let config_path = root.join("config.toml");
    let fixture = fixture_path();
    std::fs::write(
        &config_path,
        format!(
            "[mcp_servers.alpha]\ncommand = \"python3\"\nargs = [\"{}\"]\n\n[mcp_servers.alpha.env]\nFIXTURE_PROFILE = \"alpha\"\n\n[mcp_servers.beta]\ncommand = \"python3\"\nargs = [\"{}\"]\n\n[mcp_servers.beta.env]\nFIXTURE_PROFILE = \"beta\"\n",
            fixture.display(),
            fixture.display()
        ),
    )
    .unwrap();
    let configs = parse_config(&std::fs::read_to_string(&config_path).unwrap()).unwrap();

    // Discovery against the real fixture processes.
    let mut catalog = Catalog::default();
    for (name, cfg) in &configs {
        let sc = discover_server(name, cfg);
        assert_eq!(sc.status, "ok", "fixture {name} must answer: {}", sc.status);
        catalog.servers.push(sc);
    }
    catalog.sort_deterministic();
    let alpha = &catalog.servers[0];
    assert_eq!(alpha.tools.len(), 3);
    assert_eq!(alpha.resources.len(), 4);

    // Generation into a plain tree (the gate does not care that
    // the acceptance deployment snapshots it afterwards).
    let tree = root.join("fleet").join("gen-0001");
    let gen_opts = GenOptions {
        helper_path: PathBuf::from(majorana_bin),
        socket_path: root.join("gate.sock"),
    };
    let report = generate(&catalog, 1, &tree, &gen_opts).expect("generate");
    assert_eq!(report.servers_ok, 2);
    assert!(
        tree.join("tools/alpha:echo_read").exists(),
        "collision prefixing"
    );
    assert!(
        tree.join("servers/alpha/resources/evil/%2E%2E/escape")
            .exists()
    );

    // Start the gate.
    let gate = GateProc(
        Command::new(majorana_bin)
            .args([
                "gate",
                "--config",
                config_path.to_str().unwrap(),
                "--root",
                root.to_str().unwrap(),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn gate"),
    );
    let socket = root.join("gate.sock");
    for _ in 0..100 {
        if socket.exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(socket.exists(), "gate socket must appear");

    let run_script = |rel: &str, arg: &str| -> (bool, String) {
        let out = Command::new(tree.join(rel))
            .arg(arg)
            .output()
            .expect("run script");
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).to_string()
                + &String::from_utf8_lossy(&out.stderr),
        )
    };

    // Read-only tool through its generated script: allowed.
    let (ok, out) = run_script("servers/alpha/tools/echo_read", "{\"q\":\"hi\"}");
    assert!(ok, "echo_read must succeed: {out}");
    assert!(
        out.contains("echo:echo_read:hi"),
        "unexpected output: {out}"
    );

    // Write-shaped tool, empty allowlist: refused by the gate.
    let (ok, out) = run_script("servers/alpha/tools/danger_write", "{\"q\":\"hi\"}");
    assert!(!ok, "danger_write must be refused");
    assert!(out.contains("not on the allowlist"), "unexpected: {out}");

    // Schema pin: a request presenting the wrong schema hash is
    // refused even for a read-only tool.
    let alpha_tools = &catalog.servers[0].tools;
    let echo = alpha_tools.iter().find(|t| t.name == "echo_read").unwrap();
    let resp = socket_request(
        &socket,
        &serde_json::json!({
            "server": "alpha", "tool": "echo_read",
            "arguments": {"q": "x"}, "generation": 1,
            "schema_sha256": "deadbeef",
        }),
    );
    assert_eq!(resp["ok"], false);
    assert!(
        resp["error"].as_str().unwrap().contains("schema pin"),
        "unexpected: {resp}"
    );

    // Seat wall: a seat whose allowlist names only beta/echo_read
    // refuses alpha/echo_read at the gate (second layer; the
    // first layer is the script's absence from the seat tree).
    let seat_dir = root.join("seats").join("demo");
    std::fs::create_dir_all(&seat_dir).unwrap();
    std::fs::write(seat_dir.join("allowlist.txt"), "beta/echo_read\n").unwrap();
    let resp = socket_request(
        &socket,
        &serde_json::json!({
            "server": "alpha", "tool": "echo_read",
            "arguments": {"q": "x"}, "generation": 1,
            "schema_sha256": echo.schema_sha256(),
            "seat": "demo",
        }),
    );
    assert_eq!(resp["ok"], false);
    assert!(
        resp["error"].as_str().unwrap().contains("seat wall"),
        "unexpected: {resp}"
    );

    // Journal: every decision above is recorded, attributed to
    // generation 1 and to this process's uid.
    let entries = read_entries(&root.join("journal").join("invocations.jsonl")).expect("journal");
    assert!(
        entries.len() >= 4,
        "expected >=4 entries, got {}",
        entries.len()
    );
    assert!(entries.iter().all(|e| e.generation == 1));
    assert!(entries.iter().all(|e| e.catalog_sha256 == catalog.sha256()));
    assert!(
        entries
            .iter()
            .any(|e| e.decision == "allow" && e.result == "ok")
    );
    assert!(
        entries
            .iter()
            .any(|e| e.decision.contains("not on the allowlist") && e.result == "not-run")
    );
    assert!(entries.iter().any(|e| e.decision.contains("seat wall")));
    assert!(entries.iter().any(|e| e.decision.contains("schema pin")));
    assert!(
        entries.iter().all(|e| e.caller_uid != u32::MAX),
        "SO_PEERCRED must identify the caller"
    );

    drop(gate);
    let _ = std::fs::remove_dir_all(&root);
}

// ---------------------------------------------------------------------
// Harvest step 1: the identity layer through the real gate —
// credential authentication, default-deny grants, the
// proposer≠reviewer binding, and credential-bound attribution
// in the journal. Negative controls (a)–(d) from the lane brief
// are exercised here against the built binary.

#[test]
fn gate_identity_layer() {
    let root = temp_root("identity");
    let majorana_bin = env!("CARGO_BIN_EXE_majorana");
    let config_path = root.join("config.toml");
    let fixture = fixture_path();
    std::fs::write(
        &config_path,
        format!(
            "[mcp_servers.alpha]\ncommand = \"python3\"\nargs = [\"{}\"]\n\n[mcp_servers.alpha.env]\nFIXTURE_PROFILE = \"alpha\"\n",
            fixture.display()
        ),
    )
    .unwrap();
    let configs = parse_config(&std::fs::read_to_string(&config_path).unwrap()).unwrap();
    let alpha = discover_server("alpha", &configs["alpha"]);
    assert_eq!(alpha.status, "ok", "fixture must answer: {}", alpha.status);
    let echo = alpha.tools.iter().find(|t| t.name == "echo_read").unwrap();
    let echo_sha = echo.schema_sha256();

    let store = root.join("identity.json");
    let store_s = store.to_str().unwrap().to_string();
    let run_id = |args: &[&str], envs: &[(&str, String)]| -> (bool, serde_json::Value, String) {
        let mut cmd = Command::new(majorana_bin);
        cmd.arg("id").args(args);
        for (k, v) in envs {
            cmd.env(k, v);
        }
        let out = cmd.output().expect("run id CLI");
        let stdout = String::from_utf8_lossy(&out.stdout).to_string();
        let parsed = serde_json::from_str(&stdout).unwrap_or(serde_json::Value::Null);
        (
            out.status.success(),
            parsed,
            stdout + &String::from_utf8_lossy(&out.stderr),
        )
    };
    let secret_of = |v: &serde_json::Value| -> String {
        v["secret"]
            .as_str()
            .expect("mint prints a secret")
            .to_string()
    };

    // Bootstrap the store's first admin, then mint three agents.
    let (ok, boot, _) = run_id(
        &["bootstrap", "--store", &store_s, "--identity", "root"],
        &[],
    );
    assert!(ok, "bootstrap must succeed");
    let admin_env: [(&str, String); 2] = [
        ("MAJORANA_CREDENTIAL_ID", "root-admin".to_string()),
        ("MAJORANA_CREDENTIAL_SECRET", secret_of(&boot)),
    ];
    let mint = |identity: &str, role: &str| -> String {
        let (ok, v, text) = run_id(
            &[
                "mint",
                "--store",
                &store_s,
                "--identity",
                identity,
                "--role",
                role,
                "--label",
                "key",
            ],
            &admin_env,
        );
        assert!(ok, "mint {identity} must succeed: {text}");
        secret_of(&v)
    };
    let alice_secret = mint("alice", "agent");
    let bob_secret = mint("bob", "reviewer");
    let carol_secret = mint("carol", "agent");
    let grant = |identity: &str, namespace: &str, permission: &str| {
        let (ok, _, text) = run_id(
            &[
                "grant",
                "--store",
                &store_s,
                "--identity",
                identity,
                "--namespace",
                namespace,
                "--permission",
                permission,
            ],
            &admin_env,
        );
        assert!(ok, "grant {identity}/{namespace}/{permission}: {text}");
    };
    grant("alice", "alpha", "read");
    grant("alice", "alpha", "write");
    grant("alice", "commons", "write");
    grant("bob", "commons", "approve");
    // Carol deliberately receives no grants (control (c)).

    std::fs::write(root.join("allowlist.txt"), "alpha/danger_write\n").unwrap();
    let gate = GateProc(
        Command::new(majorana_bin)
            .args([
                "gate",
                "--config",
                config_path.to_str().unwrap(),
                "--root",
                root.to_str().unwrap(),
                "--credentials",
                &store_s,
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn gate"),
    );
    let socket = root.join("gate.sock");
    for _ in 0..100 {
        if socket.exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(socket.exists(), "gate socket must appear");

    let call = |tool: &str, cred: Option<(&str, &str)>, extra: serde_json::Value| {
        let mut req = serde_json::json!({
            "server": "alpha", "tool": tool,
            "arguments": {"q": "hi"}, "generation": 1,
            "schema_sha256": echo_sha,
        });
        if tool == "danger_write" {
            let danger = alpha
                .tools
                .iter()
                .find(|t| t.name == "danger_write")
                .unwrap();
            req["schema_sha256"] = serde_json::json!(danger.schema_sha256());
        }
        if let Some((id, secret)) = cred {
            req["credential_id"] = serde_json::json!(id);
            req["credential_secret"] = serde_json::json!(secret);
        }
        if let Some(obj) = extra.as_object() {
            for (k, v) in obj {
                req[k] = v.clone();
            }
        }
        socket_request(&socket, &req)
    };

    // Granted identity: read and (allowlisted) write both pass.
    let resp = call(
        "echo_read",
        Some(("alice-1", &alice_secret)),
        serde_json::json!({}),
    );
    assert_eq!(resp["ok"], true, "granted read must pass: {resp}");
    let resp = call(
        "danger_write",
        Some(("alice-1", &alice_secret)),
        serde_json::json!({}),
    );
    assert_eq!(resp["ok"], true, "granted write must pass: {resp}");

    // Control (c): a valid credential with no grant is denied.
    let resp = call(
        "echo_read",
        Some(("carol-1", &carol_secret)),
        serde_json::json!({}),
    );
    assert_eq!(resp["ok"], false);
    assert!(
        resp["error"].as_str().unwrap().contains("no grant"),
        "unexpected: {resp}"
    );

    // No credential, and a wrong secret: generic authentication failure.
    let resp = call("echo_read", None, serde_json::json!({}));
    assert_eq!(resp["ok"], false);
    assert!(
        resp["error"]
            .as_str()
            .unwrap()
            .contains("authentication failed"),
        "unexpected: {resp}"
    );
    let resp = call("echo_read", Some(("alice-1", "00")), serde_json::json!({}));
    assert_eq!(resp["ok"], false);
    assert!(
        resp["error"]
            .as_str()
            .unwrap()
            .contains("authentication failed"),
        "unexpected: {resp}"
    );

    // Control (d): alice's credential with a request claiming to
    // be bob — the call runs, and the journal (below) credits
    // alice, the credential holder, never the claimed identity.
    let resp = call(
        "echo_read",
        Some(("alice-1", &alice_secret)),
        serde_json::json!({"actor": "bob"}),
    );
    assert_eq!(resp["ok"], true, "holder-credited call must pass: {resp}");

    // Propose → self-approve refused → caller-supplied maintainer
    // refused → credential-bound approval lands.
    let resp = socket_request(
        &socket,
        &serde_json::json!({
            "action": "propose",
            "credential_id": "alice-1", "credential_secret": alice_secret,
            "namespace": "commons", "content_sha256": "a".repeat(64),
        }),
    );
    assert_eq!(resp["ok"], true, "propose must pass: {resp}");
    assert_eq!(resp["proposal"]["proposer_identity"], "alice");
    assert_eq!(resp["proposal"]["proposer_credential"], "alice-1");

    let resp = socket_request(
        &socket,
        &serde_json::json!({
            "action": "approve", "proposal_id": 1,
            "credential_id": "alice-1", "credential_secret": alice_secret,
        }),
    );
    assert_eq!(resp["ok"], false, "self-approval must be refused: {resp}");
    assert!(
        resp["error"].as_str().unwrap().contains("self-review"),
        "unexpected: {resp}"
    );

    // Control (a): a caller-supplied maintainer string in place
    // of a credential-bound identity is refused outright.
    let resp = socket_request(
        &socket,
        &serde_json::json!({
            "action": "approve", "proposal_id": 1,
            "credential_id": "bob-1", "credential_secret": bob_secret,
            "maintainer": "mallory",
        }),
    );
    assert_eq!(
        resp["ok"], false,
        "caller-supplied maintainer must fail: {resp}"
    );
    assert!(
        resp["error"]
            .as_str()
            .unwrap()
            .contains("caller-supplied identity"),
        "unexpected: {resp}"
    );

    let resp = socket_request(
        &socket,
        &serde_json::json!({
            "action": "approve", "proposal_id": 1,
            "credential_id": "bob-1", "credential_secret": bob_secret,
        }),
    );
    assert_eq!(resp["ok"], true, "bound approval must pass: {resp}");
    assert_eq!(resp["proposal"]["reviewer_identity"], "bob");
    assert_eq!(resp["proposal"]["reviewer_credential"], "bob-1");
    assert_eq!(resp["proposal"]["state"], "approved");

    // Revocation through the CLI is effective at the gate
    // immediately (the gate re-reads the store per request).
    let (ok, _, text) = run_id(
        &["revoke", "--store", &store_s, "--credential-id", "alice-1"],
        &admin_env,
    );
    assert!(ok, "revoke must succeed: {text}");
    let resp = call(
        "echo_read",
        Some(("alice-1", &alice_secret)),
        serde_json::json!({}),
    );
    assert_eq!(resp["ok"], false);
    assert!(
        resp["error"]
            .as_str()
            .unwrap()
            .contains("authentication failed"),
        "unexpected: {resp}"
    );

    // Journal attribution: every authenticated entry names the
    // credential holder; the impersonation attempt is credited
    // to alice; nothing is ever credited to "mallory" or to a
    // caller-claimed "bob" tool call.
    let entries = read_entries(&root.join("journal").join("invocations.jsonl")).expect("journal");
    assert!(
        entries
            .iter()
            .any(|e| e.actor_identity.as_deref() == Some("alice")),
        "alice must be attributed"
    );
    assert!(
        entries.iter().any(|e| e.tool == "approve"
            && e.actor_identity.as_deref() == Some("bob")
            && e.decision == "allow"),
        "the approval must be attributed to bob's credential"
    );
    assert!(
        entries
            .iter()
            .all(|e| e.actor_identity.as_deref() != Some("mallory")),
        "a caller-supplied string must never become attribution"
    );
    assert!(
        entries.iter().any(|e| e.decision.contains("self-review")),
        "the self-review refusal must be journaled"
    );

    drop(gate);
    let _ = std::fs::remove_dir_all(&root);
}
