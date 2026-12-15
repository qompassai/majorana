//! The naming law: how MCP names and URIs become filesystem paths.
//!
//! Clean-room implementation of the design law identified in the
//! mcpfs review (ADAPT #4): a merged multi-server namespace with
//! collision prefixing, and a URI-to-path mapping in which no
//! server-controlled string can ever become a traversal, a dot
//! segment, or a host path. The law is generation-time: it is a
//! discipline the generator applies, verified by the census gate
//! (no symlinks, no unexpected file types) after every generation.
//!
//! Rules:
//! - A path component is built byte-wise: bytes in `[A-Za-z0-9._-]`
//!   pass through, except that a literal `%` becomes `%25` and a
//!   literal `~` becomes `%7E` (`~` is the law's own escape prefix,
//!   so it may never appear raw). Every other byte becomes `%XX`
//!   with uppercase hex.
//! - A component that is exactly `.` or `..` has each dot encoded
//!   (`%2E`, `%2E%2E`): dot segments can never appear.
//! - An empty component becomes `~empty`.
//! - A component whose encoded form exceeds 200 bytes is replaced
//!   by the lowercase hex SHA-256 of its raw bytes.
//! - URI mapping: `scheme://a/b` becomes `scheme/a/b`. A
//!   non-hierarchical URI (`scheme:rest`, no `//`) becomes
//!   `scheme/~opaque/<encoded rest>`. A query or fragment rides in
//!   a trailing `~suffix` component holding its encoded form.
//! - A resource whose path is also a prefix of another resource's
//!   path keeps its bytes in a `~value` file inside its own
//!   directory (decided by [`resolve_resource_paths`]).
//! - Merged-namespace collision law: a tool name offered by more
//!   than one server is prefixed `<server>:<name>` for *every*
//!   instance in the merged directory; a unique name stays bare.
//!   Per-server directories always use the bare name.

use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::PathBuf;

/// Maximum bytes in one encoded path component before it is
/// replaced by its SHA-256 hex digest.
pub const MAX_COMPONENT_BYTES: usize = 200;

fn is_plain_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')
}

/// Encode one raw path component under the law. The output never
/// contains `/`, never equals `.` or `..`, and never contains a
/// raw `~` that the law did not put there itself.
pub fn encode_component(raw: &str) -> String {
    if raw.is_empty() {
        return "~empty".to_string();
    }
    if raw == "." || raw == ".." {
        return raw.bytes().map(|_| "%2E").collect();
    }
    let mut out = String::with_capacity(raw.len());
    for &b in raw.as_bytes() {
        match b {
            b'%' => out.push_str("%25"),
            b'~' => out.push_str("%7E"),
            _ if is_plain_byte(b) => out.push(b as char),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    if out.len() > MAX_COMPONENT_BYTES {
        let mut h = Sha256::new();
        h.update(raw.as_bytes());
        return format!("{:x}", h.finalize());
    }
    out
}

/// Split a URI into (scheme, hierarchical?) without a URL parser:
/// the law needs byte-exact control, not RFC normalization.
fn split_uri(uri: &str) -> (&str, &str, bool) {
    match uri.find(':') {
        Some(i) => {
            let rest = &uri[i + 1..];
            if let Some(stripped) = rest.strip_prefix("//") {
                (&uri[..i], stripped, true)
            } else {
                (&uri[..i], rest, false)
            }
        }
        None => ("~noscheme", uri, false),
    }
}

/// Map a resource URI to its path under a resources root, before
/// the `~value` disambiguation in [`resolve_resource_paths`].
/// The returned path is relative and contains no dot segments.
pub fn uri_to_path(uri: &str) -> PathBuf {
    let (scheme, rest, hierarchical) = split_uri(uri);
    let mut path = PathBuf::from(encode_component(scheme));
    // Split off query/fragment: they ride in a ~suffix component.
    let (body, suffix) = match rest.find(['?', '#']) {
        Some(i) => (&rest[..i], Some(&rest[i..])),
        None => (rest, None),
    };
    if hierarchical {
        for seg in body.split('/') {
            path.push(encode_component(seg));
        }
    } else {
        path.push("~opaque");
        if !body.is_empty() {
            for seg in body.split('/') {
                path.push(encode_component(seg));
            }
        }
    }
    if let Some(suffix) = suffix {
        path.push("~suffix");
        path.push(encode_component(suffix));
    }
    path
}

/// Resolve the final relative path for every resource URI in one
/// namespace. A resource whose mapped path is a strict prefix of
/// another's (it is both a file and a parent directory) has its
/// bytes moved to `<path>/~value`. Deterministic: input is sorted
/// before resolution.
pub fn resolve_resource_paths(uris: &[String]) -> BTreeMap<String, PathBuf> {
    let mut mapped: Vec<(String, PathBuf)> =
        uris.iter().map(|u| (u.clone(), uri_to_path(u))).collect();
    mapped.sort_by(|a, b| a.1.cmp(&b.1).then(a.0.cmp(&b.0)));
    let paths: Vec<PathBuf> = mapped.iter().map(|(_, p)| p.clone()).collect();
    let mut out = BTreeMap::new();
    for (uri, path) in mapped {
        let is_parent = paths
            .iter()
            .any(|other| other != &path && other.starts_with(&path));
        if is_parent {
            let mut p = path.clone();
            p.push("~value");
            out.insert(uri, p);
        } else {
            out.insert(uri, path);
        }
    }
    out
}

/// Sanitize a single server or tool name into one path component.
pub fn name_component(name: &str) -> String {
    encode_component(name)
}

/// The merged-namespace filename for a tool: bare when the name is
/// unique across the fleet, `<server>:<name>` for every instance
/// when it collides.
pub fn merged_tool_filename(
    server: &str,
    tool: &str,
    collision_names: &std::collections::BTreeSet<String>,
) -> String {
    if collision_names.contains(tool) {
        format!("{}:{}", name_component(server), name_component(tool))
    } else {
        name_component(tool)
    }
}

/// Quote one string as a POSIX shell single-quoted word. This is
/// the only way a value may enter an executable position in a
/// generated script.
pub fn shell_word(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// Render server-authored text for a comment block: every line is
/// re-prefixed with `# ` and every control character (including
/// ESC and DEL) is escaped as `\uXXXX`, so catalog text can never
/// break out of the comment or smuggle terminal escapes into a
/// reader. This is the injection-closure law for generated
/// scripts: server text appears ONLY through this function, and
/// only in comments.
pub fn comment_block(text: &str) -> String {
    let mut out = String::new();
    for line in text.lines() {
        out.push_str("# ");
        for ch in line.chars() {
            if ch.is_control() {
                out.push_str(&format!("\\u{:04X}", ch as u32));
            } else {
                out.push(ch);
            }
        }
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dot_segments_never_appear() {
        assert_eq!(encode_component("."), "%2E");
        assert_eq!(encode_component(".."), "%2E%2E");
        assert_eq!(encode_component(""), "~empty");
        let p = uri_to_path("evil://../escape");
        assert_eq!(p, PathBuf::from("evil/%2E%2E/escape"));
        for comp in p.components() {
            let s = comp.as_os_str().to_str().unwrap();
            assert!(s != "." && s != "..", "dot segment leaked: {s}");
        }
    }

    #[test]
    fn traversal_uri_is_inert() {
        let p = uri_to_path("test://a/../../etc/passwd");
        assert_eq!(p, PathBuf::from("test/a/%2E%2E/%2E%2E/etc/passwd"));
        assert!(!p.starts_with("/"));
    }

    #[test]
    fn literal_escape_bytes_are_encoded() {
        assert_eq!(encode_component("100%"), "100%25");
        assert_eq!(encode_component("~value"), "%7Evalue");
        assert_eq!(encode_component("a b"), "a%20b");
        assert_eq!(encode_component("a/b"), "a%2Fb");
        assert_eq!(encode_component("a:b"), "a%3Ab");
    }

    #[test]
    fn non_hierarchical_and_suffix() {
        assert_eq!(
            uri_to_path("skill:do-thing"),
            PathBuf::from("skill/~opaque/do-thing")
        );
        assert_eq!(
            uri_to_path("test://a/b?x=1#frag"),
            PathBuf::from("test/a/b/~suffix/%3Fx%3D1%23frag")
        );
    }

    #[test]
    fn overlong_component_becomes_hash() {
        let raw = "x".repeat(500);
        let enc = encode_component(&raw);
        assert_eq!(enc.len(), 64);
        assert!(enc.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn parent_resource_moves_to_value() {
        let uris = vec![
            "test://a".to_string(),
            "test://a/b".to_string(),
            "test://c".to_string(),
        ];
        let resolved = resolve_resource_paths(&uris);
        assert_eq!(resolved["test://a"], PathBuf::from("test/a/~value"));
        assert_eq!(resolved["test://a/b"], PathBuf::from("test/a/b"));
        assert_eq!(resolved["test://c"], PathBuf::from("test/c"));
    }

    #[test]
    fn shell_word_is_closed() {
        assert_eq!(shell_word("plain"), "'plain'");
        assert_eq!(shell_word("a'b"), "'a'\\''b'");
        assert_eq!(shell_word("$(touch /tmp/x)"), "'$(touch /tmp/x)'");
        assert_eq!(shell_word(""), "''");
    }

    #[test]
    fn comment_block_escapes_controls() {
        let evil = "ok\n$(rm -rf ~)\u{1b}[31mred";
        let out = comment_block(evil);
        assert!(out.contains("# ok\n"));
        assert!(out.contains("# $(rm -rf ~)"));
        assert!(out.contains("\\u001B"));
        assert!(!out.contains('\u{1b}'));
        for line in out.lines() {
            assert!(line.starts_with("# "), "line escaped its comment: {line}");
        }
    }

    #[test]
    fn merged_collision_prefixing() {
        let mut collisions = std::collections::BTreeSet::new();
        collisions.insert("echo_read".to_string());
        assert_eq!(
            merged_tool_filename("alpha", "echo_read", &collisions),
            "alpha:echo_read"
        );
        assert_eq!(
            merged_tool_filename("alpha", "unique_tool", &collisions),
            "unique_tool"
        );
    }
}
