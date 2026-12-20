# majorana

The estate's materialized MCP filesystem projection: the whole
MCP fleet as a real filesystem tree on btrfs.

`majorana gen` discovers every server in the config of record
(`~/.codex/config.toml` shape), and materializes the catalog as
files: resources and skills as real files, every tool as a
generated executable script. Each generation is a read-only
btrfs snapshot; the `fleet/CURRENT` pointer file (a plain-text
file naming the generation) flips to it atomically. Old
generations are retained (newest 3) — the fleet's catalog on any
past date is a browsable tree, and any invocation can be
re-inspected against the exact catalog that authorized it.

Generated scripts hold **no credentials**. Each execs
`majorana call`, which talks to one Unix socket: the `majorana gate`
daemon. The gate is the only process holding server sessions.
Caller identity is `SO_PEERCRED`; policy is annotation-keyed
(read-only tools allowed, write-shaped tools allowlist-gated,
per-seat allowlists as a second wall behind per-seat
allowlist-by-absence); every decision is appended to a journal
in its own btrfs subvolume, snapshotted for tamper-evidence,
each entry naming its catalog generation.

Design of record: the mcpfs review and the btrfs/ZFS CoW study
(2026-12-14) — mcpfs's naming law and script hygiene, adapted
clean-room; the invocation gate and journal are the estate
addition mcpfs omits.

## Commands

- `majorana gen --config <toml> --root <dir>` — new generation.
- `majorana gate --config <toml> --root <dir>` — the gate daemon.
- `majorana call --socket <s> --server <s> --tool <t> --generation <n> --schema-sha256 <h> -- '<json>'` — the helper the scripts exec.
- `majorana seat --root <dir> --name <seat> --allowlist <file>` — per-seat snapshot clone with allowlist-by-absence.
- `majorana bench --config <toml> --root <dir> --server <s> --tool <t> --args '<json>'` — direct vs gate-path latency.
- `majorana census --root <dir>` — tree census + hash of a generation.
- `majorana journal-snapshot --root <dir>` — snapshot the journal subvolume.
- `majorana direct-call` / `majorana direct-read` — unmediated debugging paths (no gate, no journal).

Layout under `--root`: `fleet/` (staging subvolume,
`gen-NNNN` snapshots, `CURRENT` pointer file), `journal/`
(subvolume) + `journal-snap-*`, `seats/<name>/`, `gate.sock`,
`allowlist.txt`.
