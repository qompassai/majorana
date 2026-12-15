# grove

The estate's materialized MCP filesystem projection: the whole
MCP fleet as a real filesystem tree on btrfs.

`grove gen` discovers every server in the config of record
(`~/.codex/config.toml` shape), and materializes the catalog as
files: resources and skills as real files, every tool as a
generated executable script. Each generation is a read-only
btrfs snapshot; `fleet/current` flips to it atomically. Old
generations are retained (newest 3) — the fleet's catalog on any
past date is a browsable tree, and any invocation can be
re-inspected against the exact catalog that authorized it.

Generated scripts hold **no credentials**. Each execs
`grove call`, which talks to one Unix socket: the `grove gate`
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

- `grove gen --config <toml> --root <dir>` — new generation.
- `grove gate --config <toml> --root <dir>` — the gate daemon.
- `grove call --socket <s> --server <s> --tool <t> --generation <n> --schema-sha256 <h> -- '<json>'` — the helper the scripts exec.
- `grove seat --root <dir> --name <seat> --allowlist <file>` — per-seat snapshot clone with allowlist-by-absence.
- `grove bench --config <toml> --root <dir> --server <s> --tool <t> --args '<json>'` — direct vs gate-path latency.
- `grove census --root <dir>` — tree census + hash of a generation.
- `grove journal-snapshot --root <dir>` — snapshot the journal subvolume.
- `grove direct-call` / `grove direct-read` — unmediated debugging paths (no gate, no journal).

Layout under `--root`: `fleet/` (staging subvolume,
`gen-NNNN` snapshots, `current` symlink), `journal/`
(subvolume) + `journal-snap-*`, `seats/<name>/`, `gate.sock`,
`allowlist.txt`.
