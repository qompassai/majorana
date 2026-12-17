//! Identity, credential, grant, and review primitives for the
//! gate — agent-memory harvest step 1 (trial record dispositions
//! A7, A8-corrected, A9, G6, G7-corrected, G8 in
//! `agent-memory-census-20261217/TRIAL-RECORD.md`).
//!
//! The model, in one paragraph: an *identity* is one agent; a
//! *credential* is a labelled key of an identity (per device or
//! per seat), stored only as a salted SHA-256 hash — no plaintext
//! secret ever rests in the store. Minting, revocation, and grant
//! management require an Admin credential. A *grant* is
//! (identity, namespace, permission); with no grant, every gated
//! action is denied — default-deny by construction, the corrected
//! form of the trial's opt-in default. A *proposal* records its
//! proposer from the authenticated credential, and approval
//! requires an Approve grant held by a *different identity* —
//! the proposer≠reviewer binding is a comparison of credential-
//! bound identities, so no caller-supplied string can become
//! attribution and no second credential of the same identity can
//! launder a self-approval.
//!
//! The store is one JSON file, written atomically (temp file +
//! rename, mode 0600). Loading fails closed: a missing or
//! malformed store is an error, never a silent empty store.

use crate::catalog::sha256_hex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fmt;
use std::io::Read;
use std::path::Path;

pub const COMPONENT_LEN_MAX: usize = 64;
pub const LABEL_LEN_MAX: usize = 64;
pub const NAMESPACE_LEN_MAX: usize = 96;
pub const SECRET_BYTES: usize = 32;
pub const SALT_BYTES: usize = 16;
pub const CREDENTIALS_MAX: usize = 4096;
pub const GRANTS_MAX: usize = 16384;
pub const PROPOSALS_MAX: usize = 16384;
pub const STORE_BYTES_MAX: u64 = 16 * 1024 * 1024;

/// The private namespace of an identity: `private:<identity>`.
/// Accessible to that identity alone; grants cannot widen it.
pub fn private_namespace(identity: &str) -> String {
    format!("private:{identity}")
}

fn private_owner(namespace: &str) -> Option<&str> {
    namespace.strip_prefix("private:")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Reader,
    Agent,
    Reviewer,
    Collector,
    Runner,
    Admin,
}

impl Role {
    pub fn parse(text: &str) -> Result<Role, IdentityError> {
        match text {
            "reader" => Ok(Role::Reader),
            "agent" => Ok(Role::Agent),
            "reviewer" => Ok(Role::Reviewer),
            "collector" => Ok(Role::Collector),
            "runner" => Ok(Role::Runner),
            "admin" => Ok(Role::Admin),
            _ => Err(IdentityError::InvalidComponent("role")),
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Reader => "reader",
            Role::Agent => "agent",
            Role::Reviewer => "reviewer",
            Role::Collector => "collector",
            Role::Runner => "runner",
            Role::Admin => "admin",
        }
    }
    /// Only reviewer-class roles may hold an Approve grant; the
    /// grant path refuses Approve for any other role, so approval
    /// authority cannot accumulate onto a working key by grant
    /// alone.
    pub fn can_hold_approve(self) -> bool {
        matches!(self, Role::Reviewer | Role::Admin)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Permission {
    Read,
    Write,
    Approve,
}

impl Permission {
    pub fn parse(text: &str) -> Result<Permission, IdentityError> {
        match text {
            "read" => Ok(Permission::Read),
            "write" => Ok(Permission::Write),
            "approve" => Ok(Permission::Approve),
            _ => Err(IdentityError::InvalidComponent("permission")),
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Permission::Read => "read",
            Permission::Write => "write",
            Permission::Approve => "approve",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdentityError {
    InvalidComponent(&'static str),
    StoreIo(String),
    StoreMalformed(String),
    StoreFull(&'static str),
    /// Minting without an actor is only the bootstrap of an
    /// empty store, and the bootstrap credential must be Admin.
    Bootstrap,
    NotAdmin,
    DuplicateCredential,
    UnknownCredential,
    BadSecret,
    Revoked,
    Expired,
    /// An Approve grant was offered to an identity holding no
    /// reviewer-class credential.
    ApproveRole,
    /// A grant tried to widen a private namespace to a
    /// non-owner.
    PrivateNamespace,
    NoGrant {
        identity: String,
        namespace: String,
        permission: Permission,
    },
    UnknownProposal,
    AlreadyDecided,
    /// Approval attempted by the proposer's own identity.
    SelfReview,
    /// A caller-supplied reviewer/maintainer string disagreed
    /// with the authenticated identity.
    CallerSuppliedIdentity,
}

impl fmt::Display for IdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IdentityError::InvalidComponent(kind) => write!(f, "invalid {kind}"),
            IdentityError::StoreIo(why) => write!(f, "identity store I/O: {why}"),
            IdentityError::StoreMalformed(why) => write!(f, "identity store malformed: {why}"),
            IdentityError::StoreFull(what) => write!(f, "identity store full: {what}"),
            IdentityError::Bootstrap => {
                write!(
                    f,
                    "bootstrap requires an empty store and an admin credential"
                )
            }
            IdentityError::NotAdmin => write!(f, "operation requires an admin credential"),
            IdentityError::DuplicateCredential => write!(f, "credential id already exists"),
            IdentityError::UnknownCredential => write!(f, "unknown credential"),
            IdentityError::BadSecret => write!(f, "bad secret"),
            IdentityError::Revoked => write!(f, "credential revoked"),
            IdentityError::Expired => write!(f, "credential expired"),
            IdentityError::ApproveRole => {
                write!(f, "approve grants require a reviewer-class credential")
            }
            IdentityError::PrivateNamespace => {
                write!(f, "a private namespace cannot be granted to a non-owner")
            }
            IdentityError::NoGrant {
                identity,
                namespace,
                permission,
            } => write!(
                f,
                "no grant: {identity} lacks {} on {namespace}",
                permission.as_str()
            ),
            IdentityError::UnknownProposal => write!(f, "unknown proposal"),
            IdentityError::AlreadyDecided => write!(f, "proposal already decided"),
            IdentityError::SelfReview => {
                write!(
                    f,
                    "self-review refused: reviewer identity equals proposer identity"
                )
            }
            IdentityError::CallerSuppliedIdentity => {
                write!(
                    f,
                    "caller-supplied identity refused: attribution is credential-bound"
                )
            }
        }
    }
}

impl std::error::Error for IdentityError {}

/// One labelled credential of an identity. The secret itself is
/// never stored: `secret_sha256` is SHA-256(salt ‖ secret).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CredentialRecord {
    pub credential_id: String,
    pub identity: String,
    pub label: String,
    pub role: Role,
    pub salt_hex: String,
    pub secret_sha256: String,
    pub created_ts: f64,
    pub expires_ts: Option<f64>,
    pub revoked: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GrantRecord {
    pub identity: String,
    pub namespace: String,
    pub permissions: BTreeSet<Permission>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProposalState {
    Pending,
    Approved,
    Rejected,
}

/// A reviewable proposal. `proposer_*` and `reviewer_*` are
/// written from authenticated credentials at action time; no
/// field of this record is ever populated from a caller-supplied
/// identity string.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProposalRecord {
    pub proposal_id: u64,
    pub namespace: String,
    pub content_sha256: String,
    pub proposer_identity: String,
    pub proposer_credential: String,
    pub state: ProposalState,
    pub reviewer_identity: Option<String>,
    pub reviewer_credential: Option<String>,
    pub created_ts: f64,
    pub decided_ts: Option<f64>,
}

/// The authenticated actor behind a presented credential. Every
/// authorization and attribution decision uses this — and only
/// this — as the answer to "who is acting".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Actor {
    pub identity: String,
    pub credential_id: String,
    pub role: Role,
}

/// What a mint returns: the stored record plus the plaintext
/// secret, which exists in the caller's hands exactly once (at
/// mint) and nowhere at rest.
#[derive(Debug, Clone)]
pub struct MintedCredential {
    pub record: CredentialRecord,
    pub secret_hex: String,
}

pub struct MintSpec {
    pub credential_id: String,
    pub identity: String,
    pub label: String,
    pub role: Role,
    pub expires_ts: Option<f64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IdentityStore {
    pub credentials: Vec<CredentialRecord>,
    pub grants: Vec<GrantRecord>,
    pub proposals: Vec<ProposalRecord>,
    pub next_proposal: u64,
}

fn validate_name(kind: &'static str, value: &str, max: usize) -> Result<(), IdentityError> {
    if value.is_empty() || value.len() > max {
        return Err(IdentityError::InvalidComponent(kind));
    }
    let closed = value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    if !closed || value.starts_with('.') || value.contains("..") {
        return Err(IdentityError::InvalidComponent(kind));
    }
    Ok(())
}

fn validate_namespace(value: &str) -> Result<(), IdentityError> {
    if value.is_empty() || value.len() > NAMESPACE_LEN_MAX {
        return Err(IdentityError::InvalidComponent("namespace"));
    }
    let closed = value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'));
    if !closed || value.contains("..") {
        return Err(IdentityError::InvalidComponent("namespace"));
    }
    Ok(())
}

fn validate_content_sha256(value: &str) -> Result<(), IdentityError> {
    if value.len() != 64 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(IdentityError::InvalidComponent("content_sha256"));
    }
    Ok(())
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn hex_decode(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(text.len() / 2);
    let mut i = 0;
    while i < bytes.len() {
        let hi = char::from(bytes[i]).to_digit(16)?;
        let lo = char::from(bytes[i + 1]).to_digit(16)?;
        out.push(u8::try_from(hi * 16 + lo).ok()?);
        i += 2;
    }
    Some(out)
}

fn random_bytes(count: usize) -> Result<Vec<u8>, IdentityError> {
    let mut file = std::fs::File::open("/dev/urandom")
        .map_err(|e| IdentityError::StoreIo(format!("random source: {e}")))?;
    let mut buf = vec![0u8; count];
    file.read_exact(&mut buf)
        .map_err(|e| IdentityError::StoreIo(format!("random source: {e}")))?;
    Ok(buf)
}

fn secret_digest(salt: &[u8], secret: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(salt);
    h.update(secret);
    h.finalize().into()
}

/// Constant-time equality for digest comparison: the running
/// difference never short-circuits.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

impl IdentityStore {
    pub fn credential(&self, credential_id: &str) -> Option<&CredentialRecord> {
        self.credentials
            .iter()
            .find(|c| c.credential_id == credential_id)
    }

    /// Authenticate a presented credential. Every failure mode
    /// is an error; there is no fallback identity.
    pub fn authenticate(
        &self,
        credential_id: &str,
        secret_hex: &str,
        now_ts: f64,
    ) -> Result<Actor, IdentityError> {
        let record = self
            .credential(credential_id)
            .ok_or(IdentityError::UnknownCredential)?;
        if record.revoked {
            return Err(IdentityError::Revoked);
        }
        if let Some(expires) = record.expires_ts
            && now_ts >= expires
        {
            return Err(IdentityError::Expired);
        }
        let secret = hex_decode(secret_hex).ok_or(IdentityError::BadSecret)?;
        let salt = hex_decode(&record.salt_hex)
            .ok_or_else(|| IdentityError::StoreMalformed("salt".to_string()))?;
        let stored = hex_decode(&record.secret_sha256)
            .ok_or_else(|| IdentityError::StoreMalformed("secret hash".to_string()))?;
        if !ct_eq(&secret_digest(&salt, &secret), &stored) {
            return Err(IdentityError::BadSecret);
        }
        Ok(Actor {
            identity: record.identity.clone(),
            credential_id: record.credential_id.clone(),
            role: record.role,
        })
    }

    fn require_admin(actor: Option<&Actor>) -> Result<&Actor, IdentityError> {
        match actor {
            Some(a) if a.role == Role::Admin => Ok(a),
            _ => Err(IdentityError::NotAdmin),
        }
    }

    /// Mint a credential. On an empty store the only legal mint
    /// is the bootstrap: no actor, and the credential must be an
    /// Admin. Afterwards an authenticated Admin actor is
    /// required.
    pub fn mint(
        &mut self,
        actor: Option<&Actor>,
        spec: MintSpec,
        now_ts: f64,
    ) -> Result<MintedCredential, IdentityError> {
        validate_name("credential_id", &spec.credential_id, COMPONENT_LEN_MAX)?;
        validate_name("identity", &spec.identity, COMPONENT_LEN_MAX)?;
        validate_name("label", &spec.label, LABEL_LEN_MAX)?;
        if self.credentials.is_empty() {
            if actor.is_some() || spec.role != Role::Admin {
                return Err(IdentityError::Bootstrap);
            }
        } else {
            Self::require_admin(actor)?;
        }
        if self.credential(&spec.credential_id).is_some() {
            return Err(IdentityError::DuplicateCredential);
        }
        if self.credentials.len() >= CREDENTIALS_MAX {
            return Err(IdentityError::StoreFull("credentials"));
        }
        let salt = random_bytes(SALT_BYTES)?;
        let secret = random_bytes(SECRET_BYTES)?;
        let record = CredentialRecord {
            credential_id: spec.credential_id,
            identity: spec.identity,
            label: spec.label,
            role: spec.role,
            salt_hex: hex_encode(&salt),
            secret_sha256: hex_encode(&secret_digest(&salt, &secret)),
            created_ts: now_ts,
            expires_ts: spec.expires_ts,
            revoked: false,
        };
        self.credentials.push(record.clone());
        Ok(MintedCredential {
            record,
            secret_hex: hex_encode(&secret),
        })
    }

    /// Revoke a credential (Admin only). Revocation is a flag on
    /// the record, effective at the next authentication —
    /// the gate re-reads the store per request, so through the
    /// gate it is immediate.
    pub fn revoke(&mut self, actor: &Actor, credential_id: &str) -> Result<(), IdentityError> {
        Self::require_admin(Some(actor))?;
        let record = self
            .credentials
            .iter_mut()
            .find(|c| c.credential_id == credential_id)
            .ok_or(IdentityError::UnknownCredential)?;
        record.revoked = true;
        Ok(())
    }

    fn identity_has_approve_role(&self, identity: &str) -> bool {
        self.credentials
            .iter()
            .any(|c| c.identity == identity && !c.revoked && c.role.can_hold_approve())
    }

    pub fn grant(
        &mut self,
        actor: &Actor,
        identity: &str,
        namespace: &str,
        permission: Permission,
    ) -> Result<(), IdentityError> {
        Self::require_admin(Some(actor))?;
        validate_name("identity", identity, COMPONENT_LEN_MAX)?;
        validate_namespace(namespace)?;
        if let Some(owner) = private_owner(namespace)
            && owner != identity
        {
            return Err(IdentityError::PrivateNamespace);
        }
        if permission == Permission::Approve && !self.identity_has_approve_role(identity) {
            return Err(IdentityError::ApproveRole);
        }
        if let Some(record) = self
            .grants
            .iter_mut()
            .find(|g| g.identity == identity && g.namespace == namespace)
        {
            record.permissions.insert(permission);
            return Ok(());
        }
        if self.grants.len() >= GRANTS_MAX {
            return Err(IdentityError::StoreFull("grants"));
        }
        let mut permissions = BTreeSet::new();
        permissions.insert(permission);
        self.grants.push(GrantRecord {
            identity: identity.to_string(),
            namespace: namespace.to_string(),
            permissions,
        });
        Ok(())
    }

    pub fn revoke_grant(
        &mut self,
        actor: &Actor,
        identity: &str,
        namespace: &str,
        permission: Permission,
    ) -> Result<(), IdentityError> {
        Self::require_admin(Some(actor))?;
        if let Some(record) = self
            .grants
            .iter_mut()
            .find(|g| g.identity == identity && g.namespace == namespace)
        {
            record.permissions.remove(&permission);
        }
        self.grants.retain(|g| !g.permissions.is_empty());
        Ok(())
    }

    /// The authorization question, answered from grants alone
    /// plus the private-namespace rule. No record, no access:
    /// this is the default-deny core every gated action consults.
    pub fn check(&self, actor: &Actor, namespace: &str, permission: Permission) -> bool {
        if let Some(owner) = private_owner(namespace) {
            return owner == actor.identity;
        }
        let Some(record) = self
            .grants
            .iter()
            .find(|g| g.identity == actor.identity && g.namespace == namespace)
        else {
            return false;
        };
        record.permissions.contains(&permission)
            || (permission == Permission::Read && record.permissions.contains(&Permission::Write))
    }

    pub fn require(
        &self,
        actor: &Actor,
        namespace: &str,
        permission: Permission,
    ) -> Result<(), IdentityError> {
        if self.check(actor, namespace, permission) {
            Ok(())
        } else {
            Err(IdentityError::NoGrant {
                identity: actor.identity.clone(),
                namespace: namespace.to_string(),
                permission,
            })
        }
    }

    /// Open a proposal in a namespace. The proposer is the
    /// authenticated actor — there is no parameter by which a
    /// caller could name someone else.
    pub fn propose(
        &mut self,
        actor: &Actor,
        namespace: &str,
        content_sha256: &str,
        now_ts: f64,
    ) -> Result<ProposalRecord, IdentityError> {
        validate_namespace(namespace)?;
        validate_content_sha256(content_sha256)?;
        self.require(actor, namespace, Permission::Write)?;
        if self.proposals.len() >= PROPOSALS_MAX {
            return Err(IdentityError::StoreFull("proposals"));
        }
        let proposal_id = self.next_proposal.max(1);
        self.next_proposal = proposal_id
            .checked_add(1)
            .ok_or(IdentityError::StoreFull("proposals"))?;
        let record = ProposalRecord {
            proposal_id,
            namespace: namespace.to_string(),
            content_sha256: content_sha256.to_string(),
            proposer_identity: actor.identity.clone(),
            proposer_credential: actor.credential_id.clone(),
            state: ProposalState::Pending,
            reviewer_identity: None,
            reviewer_credential: None,
            created_ts: now_ts,
            decided_ts: None,
        };
        self.proposals.push(record.clone());
        Ok(record)
    }

    /// Approve or reject a pending proposal. The binding, in
    /// order: a caller-supplied reviewer string that disagrees
    /// with the authenticated identity is refused outright; the
    /// reviewer's identity must differ from the proposer's
    /// identity (a second credential of the same identity does
    /// not launder a self-approval); the reviewer must hold an
    /// Approve grant on the proposal's namespace. The recorded
    /// reviewer is the authenticated actor, always.
    pub fn decide_proposal(
        &mut self,
        actor: &Actor,
        proposal_id: u64,
        approve: bool,
        caller_supplied_reviewer: Option<&str>,
        now_ts: f64,
    ) -> Result<ProposalRecord, IdentityError> {
        if let Some(supplied) = caller_supplied_reviewer
            && supplied != actor.identity
        {
            return Err(IdentityError::CallerSuppliedIdentity);
        }
        let index = self
            .proposals
            .iter()
            .position(|p| p.proposal_id == proposal_id)
            .ok_or(IdentityError::UnknownProposal)?;
        let proposal = &self.proposals[index];
        if proposal.state != ProposalState::Pending {
            return Err(IdentityError::AlreadyDecided);
        }
        if proposal.proposer_identity == actor.identity {
            return Err(IdentityError::SelfReview);
        }
        let namespace = proposal.namespace.clone();
        self.require(actor, &namespace, Permission::Approve)?;
        let record = &mut self.proposals[index];
        record.state = if approve {
            ProposalState::Approved
        } else {
            ProposalState::Rejected
        };
        record.reviewer_identity = Some(actor.identity.clone());
        record.reviewer_credential = Some(actor.credential_id.clone());
        record.decided_ts = Some(now_ts);
        Ok(record.clone())
    }

    /// Load a store from disk. Fail-closed: a missing file, an
    /// oversize file, unparseable content, or a duplicate
    /// credential id are all errors — a gate that cannot load
    /// its store must refuse to start, never improvise an empty
    /// (and therefore either useless or, worse, open) one.
    pub fn load(path: &Path) -> Result<IdentityStore, IdentityError> {
        let metadata = std::fs::metadata(path)
            .map_err(|e| IdentityError::StoreIo(format!("stat {}: {e}", path.display())))?;
        if metadata.len() > STORE_BYTES_MAX {
            return Err(IdentityError::StoreMalformed(format!(
                "{} exceeds {STORE_BYTES_MAX} bytes",
                path.display()
            )));
        }
        let text = std::fs::read_to_string(path)
            .map_err(|e| IdentityError::StoreIo(format!("read {}: {e}", path.display())))?;
        let store: IdentityStore = serde_json::from_str(&text)
            .map_err(|e| IdentityError::StoreMalformed(format!("{e}")))?;
        let mut seen = BTreeSet::new();
        for record in &store.credentials {
            if !seen.insert(record.credential_id.clone()) {
                return Err(IdentityError::StoreMalformed(format!(
                    "duplicate credential id {}",
                    record.credential_id
                )));
            }
        }
        Ok(store)
    }

    /// Persist the store atomically: serialize to a temp file in
    /// the destination directory (mode 0600 — the file carries
    /// credential hashes and the grant map), sync, rename over.
    pub fn save(&self, path: &Path) -> Result<(), IdentityError> {
        let parent = path
            .parent()
            .ok_or_else(|| IdentityError::StoreIo(format!("no parent for {}", path.display())))?;
        std::fs::create_dir_all(parent)
            .map_err(|e| IdentityError::StoreIo(format!("mkdir {}: {e}", parent.display())))?;
        let text = serde_json::to_string_pretty(self)
            .map_err(|e| IdentityError::StoreMalformed(e.to_string()))?;
        let tmp = parent.join(format!(".identity-{}-tmp", std::process::id()));
        {
            use std::io::Write;
            use std::os::unix::fs::PermissionsExt;
            let mut file = std::fs::File::create(&tmp)
                .map_err(|e| IdentityError::StoreIo(format!("create {}: {e}", tmp.display())))?;
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))
                .map_err(|e| IdentityError::StoreIo(format!("chmod {}: {e}", tmp.display())))?;
            file.write_all(text.as_bytes())
                .and_then(|()| file.sync_all())
                .map_err(|e| IdentityError::StoreIo(format!("write {}: {e}", tmp.display())))?;
        }
        std::fs::rename(&tmp, path)
            .map_err(|e| IdentityError::StoreIo(format!("rename to {}: {e}", path.display())))?;
        Ok(())
    }
}

/// SHA-256 hex of a text value, for callers that need a content
/// hash in the proposal shape.
pub fn content_sha256(text: &str) -> String {
    sha256_hex(text.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: f64 = 1_700_000_000.0;

    fn spec(credential_id: &str, identity: &str, role: Role) -> MintSpec {
        MintSpec {
            credential_id: credential_id.to_string(),
            identity: identity.to_string(),
            label: format!("{identity}-key"),
            role,
            expires_ts: None,
        }
    }

    fn boot() -> (IdentityStore, Actor, String) {
        let mut store = IdentityStore::default();
        let minted = store
            .mint(None, spec("root-1", "root", Role::Admin), NOW)
            .expect("bootstrap mint");
        let actor = store
            .authenticate("root-1", &minted.secret_hex, NOW)
            .expect("bootstrap authenticate");
        (store, actor, minted.secret_hex)
    }

    fn mint_as(
        store: &mut IdentityStore,
        admin: &Actor,
        credential_id: &str,
        identity: &str,
        role: Role,
    ) -> (Actor, String) {
        let minted = store
            .mint(Some(admin), spec(credential_id, identity, role), NOW)
            .expect("admin mint");
        let actor = store
            .authenticate(credential_id, &minted.secret_hex, NOW)
            .expect("authenticate minted");
        (actor, minted.secret_hex)
    }

    #[test]
    fn bootstrap_requires_empty_store_and_admin_role() {
        let mut store = IdentityStore::default();
        match store.mint(None, spec("a-1", "alice", Role::Agent), NOW) {
            Err(IdentityError::Bootstrap) => {}
            other => panic!("expected Bootstrap, got {other:?}"),
        }
        let (store2, _actor, _secret) = boot();
        let mut store2 = store2;
        match store2.mint(None, spec("b-1", "bob", Role::Admin), NOW) {
            Err(IdentityError::NotAdmin) => {}
            other => panic!("expected NotAdmin, got {other:?}"),
        }
    }

    #[test]
    fn non_admin_cannot_mint_or_grant() {
        let (mut store, admin, _) = boot();
        let (alice, _) = mint_as(&mut store, &admin, "alice-1", "alice", Role::Agent);
        match store.mint(Some(&alice), spec("x-1", "x", Role::Agent), NOW) {
            Err(IdentityError::NotAdmin) => {}
            other => panic!("expected NotAdmin, got {other:?}"),
        }
        match store.grant(&alice, "alice", "alpha", Permission::Read) {
            Err(IdentityError::NotAdmin) => {}
            other => panic!("expected NotAdmin, got {other:?}"),
        }
    }

    #[test]
    fn secret_is_never_stored() {
        let (store, _admin, secret) = boot();
        let text = serde_json::to_string(&store).expect("serialize");
        assert!(!text.contains(&secret), "store must not contain the secret");
        let record = &store.credentials[0];
        assert_ne!(record.secret_sha256, secret);
        assert_eq!(record.secret_sha256.len(), 64);
    }

    #[test]
    fn authenticate_paths_fail_closed() {
        let (mut store, admin, _) = boot();
        let (_alice, secret) = mint_as(&mut store, &admin, "alice-1", "alice", Role::Agent);
        assert!(store.authenticate("alice-1", &secret, NOW).is_ok());
        match store.authenticate("alice-1", "00".repeat(32).as_str(), NOW) {
            Err(IdentityError::BadSecret) => {}
            other => panic!("expected BadSecret, got {other:?}"),
        }
        match store.authenticate("nobody-1", &secret, NOW) {
            Err(IdentityError::UnknownCredential) => {}
            other => panic!("expected UnknownCredential, got {other:?}"),
        }
        store.revoke(&admin, "alice-1").expect("revoke");
        match store.authenticate("alice-1", &secret, NOW) {
            Err(IdentityError::Revoked) => {}
            other => panic!("expected Revoked, got {other:?}"),
        }
    }

    #[test]
    fn expired_credential_is_refused() {
        let (mut store, admin, _) = boot();
        let mut s = spec("temp-1", "temp", Role::Agent);
        s.expires_ts = Some(NOW + 10.0);
        let minted = store.mint(Some(&admin), s, NOW).expect("mint expiring");
        assert!(
            store
                .authenticate("temp-1", &minted.secret_hex, NOW + 5.0)
                .is_ok()
        );
        match store.authenticate("temp-1", &minted.secret_hex, NOW + 20.0) {
            Err(IdentityError::Expired) => {}
            other => panic!("expected Expired, got {other:?}"),
        }
    }

    #[test]
    fn default_deny_then_grants() {
        let (mut store, admin, _) = boot();
        let (alice, _) = mint_as(&mut store, &admin, "alice-1", "alice", Role::Agent);
        // No grant: every permission denied (control (c) at core level).
        assert!(!store.check(&alice, "alpha", Permission::Read));
        assert!(!store.check(&alice, "alpha", Permission::Write));
        assert!(!store.check(&alice, "alpha", Permission::Approve));
        store
            .grant(&admin, "alice", "alpha", Permission::Read)
            .expect("grant read");
        assert!(store.check(&alice, "alpha", Permission::Read));
        assert!(!store.check(&alice, "alpha", Permission::Write));
        store
            .grant(&admin, "alice", "alpha", Permission::Write)
            .expect("grant write");
        assert!(store.check(&alice, "alpha", Permission::Write));
        // A grant on one namespace says nothing about another.
        assert!(!store.check(&alice, "beta", Permission::Read));
        store
            .revoke_grant(&admin, "alice", "alpha", Permission::Write)
            .expect("revoke write");
        assert!(!store.check(&alice, "alpha", Permission::Write));
    }

    #[test]
    fn approve_grant_requires_reviewer_class_role() {
        let (mut store, admin, _) = boot();
        let (_alice, _) = mint_as(&mut store, &admin, "alice-1", "alice", Role::Agent);
        match store.grant(&admin, "alice", "commons", Permission::Approve) {
            Err(IdentityError::ApproveRole) => {}
            other => panic!("expected ApproveRole, got {other:?}"),
        }
        let (_bob, _) = mint_as(&mut store, &admin, "bob-1", "bob", Role::Reviewer);
        store
            .grant(&admin, "bob", "commons", Permission::Approve)
            .expect("grant approve to reviewer");
    }

    #[test]
    fn private_namespace_is_owner_only() {
        let (mut store, admin, _) = boot();
        let (alice, _) = mint_as(&mut store, &admin, "alice-1", "alice", Role::Agent);
        let (bob, _) = mint_as(&mut store, &admin, "bob-1", "bob", Role::Agent);
        let ns = private_namespace("alice");
        assert!(store.check(&alice, &ns, Permission::Read));
        assert!(store.check(&alice, &ns, Permission::Write));
        assert!(!store.check(&bob, &ns, Permission::Read));
        // The grant path refuses to widen it...
        match store.grant(&admin, "bob", &ns, Permission::Read) {
            Err(IdentityError::PrivateNamespace) => {}
            other => panic!("expected PrivateNamespace, got {other:?}"),
        }
        // ...and check() refuses even a hand-forged grant record.
        store.grants.push(GrantRecord {
            identity: "bob".to_string(),
            namespace: ns.clone(),
            permissions: [Permission::Read].into_iter().collect(),
        });
        assert!(!store.check(&bob, &ns, Permission::Read));
    }

    fn commons_store() -> (IdentityStore, Actor, Actor, Actor) {
        let (mut store, admin, _) = boot();
        let (alice, _) = mint_as(&mut store, &admin, "alice-1", "alice", Role::Agent);
        let (bob, _) = mint_as(&mut store, &admin, "bob-1", "bob", Role::Reviewer);
        store
            .grant(&admin, "alice", "commons", Permission::Write)
            .expect("alice write");
        store
            .grant(&admin, "bob", "commons", Permission::Approve)
            .expect("bob approve");
        (store, admin, alice, bob)
    }

    #[test]
    fn propose_requires_write_grant() {
        let (mut store, admin, _) = boot();
        let (carol, _) = mint_as(&mut store, &admin, "carol-1", "carol", Role::Agent);
        match store.propose(&carol, "commons", &"a".repeat(64), NOW) {
            Err(IdentityError::NoGrant { .. }) => {}
            other => panic!("expected NoGrant, got {other:?}"),
        }
    }

    #[test]
    fn approval_binds_reviewer_and_refuses_self_review() {
        let (mut store, _admin, alice, bob) = commons_store();
        let proposal = store
            .propose(&alice, "commons", &"a".repeat(64), NOW)
            .expect("propose");
        assert_eq!(proposal.proposer_identity, "alice");
        assert_eq!(proposal.proposer_credential, "alice-1");
        // Self-approval by the proposer's own credential: refused.
        match store.decide_proposal(&alice, proposal.proposal_id, true, None, NOW) {
            Err(IdentityError::SelfReview) => {}
            other => panic!("expected SelfReview, got {other:?}"),
        }
        // Caller-supplied maintainer string: refused outright (control (a)).
        match store.decide_proposal(&bob, proposal.proposal_id, true, Some("mallory"), NOW) {
            Err(IdentityError::CallerSuppliedIdentity) => {}
            other => panic!("expected CallerSuppliedIdentity, got {other:?}"),
        }
        // A clean approval records the credential-bound reviewer.
        let decided = store
            .decide_proposal(&bob, proposal.proposal_id, true, None, NOW)
            .expect("approve");
        assert_eq!(decided.state, ProposalState::Approved);
        assert_eq!(decided.reviewer_identity.as_deref(), Some("bob"));
        assert_eq!(decided.reviewer_credential.as_deref(), Some("bob-1"));
        match store.decide_proposal(&bob, proposal.proposal_id, true, None, NOW) {
            Err(IdentityError::AlreadyDecided) => {}
            other => panic!("expected AlreadyDecided, got {other:?}"),
        }
    }

    #[test]
    fn second_credential_of_same_identity_cannot_self_approve() {
        let (mut store, admin, alice, _bob) = commons_store();
        // Alice accumulates a reviewer credential and an Approve
        // grant — the identity comparison still refuses.
        let (alice_reviewer, _) = mint_as(&mut store, &admin, "alice-2", "alice", Role::Reviewer);
        store
            .grant(&admin, "alice", "commons", Permission::Approve)
            .expect("grant approve to alice");
        let proposal = store
            .propose(&alice, "commons", &"b".repeat(64), NOW)
            .expect("propose");
        match store.decide_proposal(&alice_reviewer, proposal.proposal_id, true, None, NOW) {
            Err(IdentityError::SelfReview) => {}
            other => panic!("expected SelfReview, got {other:?}"),
        }
    }

    #[test]
    fn load_fails_closed_and_roundtrips() {
        let dir =
            std::env::temp_dir().join(format!("majorana-identity-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("identity.json");
        match IdentityStore::load(&path) {
            Err(IdentityError::StoreIo(_)) => {}
            other => panic!("expected StoreIo for missing file, got {other:?}"),
        }
        let (store, _admin, secret) = boot();
        store.save(&path).expect("save");
        let loaded = IdentityStore::load(&path).expect("load");
        assert!(loaded.authenticate("root-1", &secret, NOW).is_ok());
        std::fs::write(&path, "not json").expect("corrupt");
        match IdentityStore::load(&path) {
            Err(IdentityError::StoreMalformed(_)) => {}
            other => panic!("expected StoreMalformed, got {other:?}"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
