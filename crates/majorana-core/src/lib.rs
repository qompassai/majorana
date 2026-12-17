//! majorana-core: the framework-free core of majorana, the estate's
//! materialized MCP filesystem projection.
//!
//! - `catalog`: fleet configuration + discovered catalog model.
//! - `mcp`: a minimal modern-era (2026-07-28) MCP stdio client.
//! - `naming`: the naming law (ADAPT #4) — merged namespace with
//!   collision prefixing, URI-to-path mapping, shell quoting and
//!   comment escaping. Server text can never become a path, a
//!   traversal, or executable code.
//! - `gen`: the generator that materializes a catalog as a real
//!   filesystem tree (the btrfs design in the CoW study).
//! - `policy`: the invocation gate's `decide()` (ADAPT #2).
//! - `journal`: the append-only invocation journal whose entries
//!   name the catalog generation behind every invocation.
//! - `identity`: credential, grant, namespace, and review
//!   primitives for the gate (agent-memory harvest step 1):
//!   hash-only credentials, admin-gated minting, default-deny
//!   grants, and the credential-bound proposer≠reviewer rule.

pub mod catalog;
pub mod generate;
pub mod identity;
pub mod journal;
pub mod mcp;
pub mod naming;
pub mod policy;
