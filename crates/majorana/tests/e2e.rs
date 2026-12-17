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
