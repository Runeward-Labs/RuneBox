//! Charter subsumption: a conservative proof that a child Charter grants no
//! more power than its parent's.
//!
//! A delegated child, a fork or any other derived agent may run under a
//! different Charter than the one it was derived from only when that
//! Charter is *provably no broader*. [`check_subsumption`] decides this
//! dimension by dimension and is deliberately one-sided: it may refuse a
//! child that is in fact narrower (when containment cannot be decided
//! cheaply), but it never accepts a broader one. A refusal names the
//! dimension and the rule that could not be proven, so an operator can fix
//! the child Charter.
//!
//! What "no broader" means per dimension:
//!
//! - **Authority policy** (`[[policy]]`, `policy_default`): for *every*
//!   action, the child's verdict ranks at or below the parent's
//!   (deny < require-approval < allow). The built-in first-match-wins rules
//!   are compared exactly over a finite partition of the action space: tool
//!   names, every byte-string argument (a product automaton over all `match`
//!   globs) and every combination of `match_argv` outcomes (treated as
//!   independent, which over-approximates the real actions). Rule order is
//!   honoured, so a child allow that shadows a parent deny is caught and a
//!   child deny the parent lacked is fine. CEL, Rego and policy bundles are
//!   only accepted when their configuration is identical (bundles pinned by
//!   digest, Rego inline), when the child's rules deny everything, or when
//!   the parent's rules allow everything.
//! - **Network** (`[network]`, `[[endpoint]]`, `[[credential]]`): every
//!   hostname and IP the child's egress gate admits, the parent's admits;
//!   strict enforcement is kept; an endpoint the parent inspects is
//!   inspected at least as tightly in the child (same protocol, mode,
//!   credential, binaries, budgets, the parent's deny rules, and a prefix
//!   of its ordered allow rules); every child credential is one of the
//!   parent's.
//! - **Containment**: isolation floor, host type, image, user, entrypoint,
//!   OCI runtime, seccomp/AppArmor and `copy_from` are unchanged, the root
//!   stays read-only, `[filesystem]` grants are beneath the parent's and
//!   Landlock is no weaker, `[process]` identity is unchanged.
//! - **Capabilities**: persistent workspace, self-service schedules and the
//!   browser IDE only when the parent has them.
//! - **Rationing**: every cap the parent sets is set in the child and no
//!   higher; loop detection is at least as sensitive.
//! - **Secrets and evidence**: every `[[env]]` and `[[file]]` entry is one of
//!   the parent's; the Chronicle sink is unchanged, redaction is not
//!   disabled and every parent scrub pattern is kept; every parent
//!   `[withhold]` path, detector and pattern is kept.
//!
//! Not compared because they grant no authority: the Charter's name and
//! source, `prompt`, `capabilities` (image discovery), `packages` (installed
//! only by `--provision`), `[cohort]`, `host.workdir` (except as a
//! filesystem grant) and the workspace idle timeout.

use std::fmt;

use runebox_charter::Charter;

mod containment;
mod evidence;
mod glob;
mod ip;
mod network;
mod policy;
mod rationing;

use containment::{check_features, check_filesystem, check_host, check_isolation, check_process};
use evidence::{check_chronicle, check_secrets, check_withhold};
use network::{check_network, norm_host};
use policy::check_policy;
use rationing::check_rationing;

/// Largest product automaton explored for one tool's `match` globs before
/// the proof gives up (and refuses).
pub const MAX_GLOB_STATES: usize = 50_000;
/// Most distinct `match_argv` globs per tool the proof enumerates.
pub const MAX_ARGV_GLOBS: usize = 10;

/// A child Charter could not be proven no broader than its parent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    /// The Charter dimension (`policy`, `network`, `filesystem`, ...).
    pub dimension: &'static str,
    /// What the child grants (or may grant) beyond the parent, naming the
    /// rule involved.
    pub reason: String,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.dimension, self.reason)
    }
}

impl std::error::Error for Refusal {}

fn refuse<T>(dimension: &'static str, reason: impl Into<String>) -> Result<T, Refusal> {
    Err(Refusal {
        dimension,
        reason: reason.into(),
    })
}

/// How a child Charter was accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Proof {
    /// The child's Charter is the parent's (same name, same content).
    Exact,
    /// A different Charter, proven no broader dimension by dimension.
    Subsumed(Vec<(&'static str, String)>),
}

impl Proof {
    /// `exact` or `subsumed`.
    pub fn method(&self) -> &'static str {
        match self {
            Self::Exact => "exact",
            Self::Subsumed(_) => "subsumed",
        }
    }

    /// A one-line account of what was proven, for the Chronicle.
    pub fn summary(&self) -> String {
        match self {
            Self::Exact => "identical charter".into(),
            Self::Subsumed(steps) => steps
                .iter()
                .map(|(d, note)| format!("{d}: {note}"))
                .collect::<Vec<_>>()
                .join("; "),
        }
    }
}

/// Whether two Charters are the same contract: equal in everything but
/// their name, source path and discovered `capabilities`.
pub fn charters_equivalent(a: &Charter, b: &Charter) -> bool {
    let strip = |c: &Charter| Charter {
        name: String::new(),
        source: Default::default(),
        capabilities: Vec::new(),
        ..c.clone()
    };
    strip(a) == strip(b)
}

/// Proves that `child` grants no more than `parent` (see the module docs),
/// or explains which dimension and rule could not be proven.
///
/// `operator_default` is the control plane's `RUNEBOX_POLICY_DEFAULT`,
/// which decides the no-match verdict of a Charter without
/// `policy_default`. Same name and equivalent content is the exact fast
/// path.
pub fn check_subsumption(
    parent: &Charter,
    child: &Charter,
    operator_default: Option<&str>,
) -> Result<Proof, Refusal> {
    if parent.name == child.name && charters_equivalent(parent, child) {
        return Ok(Proof::Exact);
    }
    let steps = vec![
        ("policy", check_policy(parent, child, operator_default)?),
        ("network", check_network(parent, child)?),
        ("isolation", check_isolation(parent, child)?),
        ("host", check_host(parent, child)?),
        ("filesystem", check_filesystem(parent, child)?),
        ("process", check_process(parent, child)?),
        ("features", check_features(parent, child)?),
        ("rationing", check_rationing(parent, child)?),
        ("secrets", check_secrets(parent, child)?),
        ("chronicle", check_chronicle(parent, child)?),
        ("withhold", check_withhold(parent, child)?),
    ];
    Ok(Proof::Subsumed(steps))
}

/// Every dimension in which `child` may grant more than `parent`, for a
/// review of a Charter change. Unlike [`check_subsumption`], which stops at
/// the first dimension, this checks them all; each entry names the first
/// rule found in its dimension. Empty when `child` is proven no broader.
pub fn broadening(
    parent: &Charter,
    child: &Charter,
    operator_default: Option<&str>,
) -> Vec<Refusal> {
    if parent.name == child.name && charters_equivalent(parent, child) {
        return Vec::new();
    }
    [
        check_policy(parent, child, operator_default),
        check_network(parent, child),
        check_isolation(parent, child),
        check_host(parent, child),
        check_filesystem(parent, child),
        check_process(parent, child),
        check_features(parent, child),
        check_rationing(parent, child),
        check_secrets(parent, child),
        check_chronicle(parent, child),
        check_withhold(parent, child),
    ]
    .into_iter()
    .filter_map(Result::err)
    .collect()
}

/// A place a credential reaches in a changed Charter that it did not reach
/// before.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialReach {
    /// The `[[endpoint]]` name (or its host when unnamed).
    pub endpoint: String,
    /// Host and port the credential is injected for.
    pub host: String,
    /// Port the credential is injected for.
    pub port: u16,
    /// The `[[credential]]` name.
    pub credential: String,
}

impl fmt::Display for CredentialReach {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "credential {:?} is sent to {}:{} (endpoint {:?})",
            self.credential, self.host, self.port, self.endpoint
        )
    }
}

/// The endpoints of `child` that inject a credential where `parent` did not
/// inject that credential (same host, port and credential name), such as a
/// new host reachable with a credential.
pub fn new_credential_reach(parent: &Charter, child: &Charter) -> Vec<CredentialReach> {
    let port = |p: u16| if p == 0 { 443 } else { p };
    child
        .endpoints
        .iter()
        .filter(|e| !e.credential.trim().is_empty())
        .filter(|e| {
            !parent.endpoints.iter().any(|pe| {
                norm_host(&pe.host) == norm_host(&e.host)
                    && port(pe.port) == port(e.port)
                    && pe.credential == e.credential
            })
        })
        .map(|e| CredentialReach {
            endpoint: if e.name.is_empty() {
                e.host.clone()
            } else {
                e.name.clone()
            },
            host: norm_host(&e.host),
            port: port(e.port),
            credential: e.credential.clone(),
        })
        .collect()
}

#[cfg(test)]
mod tests;
