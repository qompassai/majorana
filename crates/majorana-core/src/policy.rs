//! The invocation gate policy — ADAPT #2's `decide()`.
//!
//! Pure and framework-free: given a tool, the global allowlist,
//! and (for a seat tree) the seat's allowed set, decide whether
//! an invocation may proceed. The rule, in order:
//!
//! 1. Seat wall: if the call comes from a seat tree and the
//!    (server, tool) pair is not in the seat's allowed set, deny.
//!    (By construction the script should not even exist in that
//!    seat's tree; the gate re-derives the allowlist so neither
//!    layer's defect alone opens the fleet.)
//! 2. Schema pin: if the caller presents a schema hash that does
//!    not match the tool's current schema, deny — the script was
//!    written for a different catalog generation.
//! 3. Read-only: a tool annotated read-only (and not
//!    destructive) is allowed.
//! 4. Allowlist: a write-shaped tool is allowed only if the
//!    global allowlist names it (`server/tool` or `server/*`).
//! 5. Otherwise deny.
//!
//! Every decision, allow or deny, is journaled by the caller.

use crate::catalog::ToolDef;
use std::collections::BTreeSet;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Deny(String),
}

/// An allowlist parsed from a text file: one `server/tool` (or
/// `server/*`) per line, `#` comments, blanks ignored.
#[derive(Debug, Clone, Default)]
pub struct Allowlist {
    entries: BTreeSet<String>,
}

impl Allowlist {
    pub fn parse(text: &str) -> Allowlist {
        let mut entries = BTreeSet::new();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            entries.insert(line.to_string());
        }
        Allowlist { entries }
    }
    pub fn contains(&self, server: &str, tool: &str) -> bool {
        self.entries.contains(&format!("{server}/{tool}"))
            || self.entries.contains(&format!("{server}/*"))
    }
    pub fn insert(&mut self, server: &str, tool: &str) {
        self.entries.insert(format!("{server}/{tool}"));
    }
    pub fn len(&self) -> usize {
        self.entries.len()
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

pub fn decide(
    server: &str,
    tool: &ToolDef,
    presented_schema_sha256: Option<&str>,
    allowlist: &Allowlist,
    seat_allowed: Option<&Allowlist>,
) -> Decision {
    if let Some(seat) = seat_allowed
        && !seat.contains(server, &tool.name)
    {
        return Decision::Deny(format!(
            "seat wall: {server}/{} not in the seat's allowed set",
            tool.name
        ));
    }
    if let Some(presented) = presented_schema_sha256
        && presented != tool.schema_sha256()
    {
        return Decision::Deny(format!(
            "schema pin mismatch for {server}/{}: script was generated for another catalog",
            tool.name
        ));
    }
    if tool.annotations.is_read_only() {
        return Decision::Allow;
    }
    if allowlist.contains(server, &tool.name) {
        return Decision::Allow;
    }
    Decision::Deny(format!(
        "write-shaped tool {server}/{} is not on the allowlist",
        tool.name
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::{ToolAnnotations, ToolDef};

    fn tool(name: &str, read_only: bool, destructive: bool) -> ToolDef {
        ToolDef {
            name: name.to_string(),
            description: String::new(),
            input_schema: serde_json::json!({"type": "object"}),
            annotations: ToolAnnotations {
                read_only: Some(read_only),
                destructive: Some(destructive),
                idempotent: None,
                open_world: None,
            },
        }
    }

    #[test]
    fn read_only_allowed_write_shaped_denied() {
        let empty = Allowlist::default();
        assert_eq!(
            decide("s", &tool("peek", true, false), None, &empty, None),
            Decision::Allow
        );
        match decide("s", &tool("poke", false, false), None, &empty, None) {
            Decision::Deny(why) => assert!(why.contains("not on the allowlist")),
            other => panic!("expected deny, got {other:?}"),
        }
    }

    #[test]
    fn allowlist_admits_write_shaped() {
        let al = Allowlist::parse("s/poke\n# comment\nother/*\n");
        assert_eq!(
            decide("s", &tool("poke", false, false), None, &al, None),
            Decision::Allow
        );
        assert_eq!(
            decide("other", &tool("anything", false, false), None, &al, None),
            Decision::Allow
        );
    }

    #[test]
    fn seat_wall_denies_even_read_only() {
        let seat = Allowlist::parse("s/peek\n");
        match decide(
            "s",
            &tool("other_peek", true, false),
            None,
            &Allowlist::default(),
            Some(&seat),
        ) {
            Decision::Deny(why) => assert!(why.contains("seat wall")),
            other => panic!("expected seat deny, got {other:?}"),
        }
    }

    #[test]
    fn schema_pin_mismatch_denied() {
        let t = tool("peek", true, false);
        match decide("s", &t, Some("deadbeef"), &Allowlist::default(), None) {
            Decision::Deny(why) => assert!(why.contains("schema pin")),
            other => panic!("expected pin deny, got {other:?}"),
        }
        assert_eq!(
            decide(
                "s",
                &t,
                Some(&t.schema_sha256()),
                &Allowlist::default(),
                None
            ),
            Decision::Allow
        );
    }

    #[test]
    fn destructive_defeats_read_only_at_the_gate() {
        match decide(
            "s",
            &tool("shred", true, true),
            None,
            &Allowlist::default(),
            None,
        ) {
            Decision::Deny(_) => {}
            other => panic!("expected deny, got {other:?}"),
        }
    }
}
