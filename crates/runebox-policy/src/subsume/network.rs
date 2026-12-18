//! Network: egress gate, endpoints and credentials.

use std::collections::BTreeSet;
use std::net::IpAddr;

use runebox_charter::{Charter, Endpoint, NetworkRule, RequestRule};

use super::ip::check_ip_cells;
use super::{Refusal, refuse};

fn has_broker(c: &Charter) -> bool {
    !c.endpoints.is_empty() || !c.credentials.is_empty()
}

/// Whether the sandbox's traffic goes through the egress gate at all; an
/// unproxied network is fully open.
fn proxied(c: &Charter) -> bool {
    c.network.deny_by_default() || has_broker(c)
}

/// The egress policy's verdict test: only `allow` (any case) permits, and
/// an unset rule verdict means allow.
pub(super) fn rule_allows(r: &NetworkRule) -> bool {
    r.verdict.is_empty() || r.verdict.trim().eq_ignore_ascii_case("allow")
}

pub(super) fn default_allows(c: &Charter) -> bool {
    let d = c.network.default.trim();
    d.is_empty() || d.eq_ignore_ascii_case("allow")
}

pub(super) fn norm_host(h: &str) -> String {
    h.trim().to_lowercase()
}

/// The egress gate's hostname matcher: exact, or `*.suffix` for any
/// subdomain (never the bare domain).
fn hostname_matches(pattern: &str, host: &str) -> bool {
    let pattern = norm_host(pattern);
    let host = norm_host(host);
    if pattern.is_empty() {
        return false;
    }
    if let Some(suffix) = pattern.strip_prefix("*.") {
        return host.ends_with(&format!(".{suffix}")) && host.len() > suffix.len() + 1;
    }
    pattern == host
}

/// The first hostname rule's verdict for `host`, with its index.
fn first_hostname(c: &Charter, host: &str) -> Option<(usize, bool)> {
    c.network
        .rules
        .iter()
        .enumerate()
        .filter(|(_, r)| !r.hostname.is_empty())
        .find(|(_, r)| hostname_matches(&r.hostname, host))
        .map(|(i, r)| (i, rule_allows(r)))
}

fn ep_port(e: &Endpoint) -> u16 {
    if e.port == 0 { 443 } else { e.port }
}

fn first_endpoint<'a>(c: &'a Charter, host: &str, port: u16) -> Option<(usize, &'a Endpoint)> {
    if !has_broker(c) {
        return None;
    }
    c.endpoints
        .iter()
        .enumerate()
        .find(|(_, e)| ep_port(e) == port && hostname_matches(&e.host, host))
}

/// The gate's decision for a hostname destination: a broker endpoint is
/// reachable unless a hostname rule denies it; anything else must be
/// explicitly allowlisted.
fn host_allowed(c: &Charter, host: &str, port: u16) -> bool {
    let first = first_hostname(c, host).map(|(_, v)| v);
    if first_endpoint(c, host, port).is_some() {
        first != Some(false)
    } else {
        first == Some(true)
    }
}

/// Whether a hostname pattern could match the text of an IP literal, which
/// the IP analysis below does not model.
fn ip_capable(pattern: &str) -> bool {
    let p = norm_host(pattern);
    if let Some(suffix) = p.strip_prefix("*.") {
        return !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit() || b == b'.');
    }
    p.parse::<IpAddr>().is_ok() || p.contains(':')
}

pub(super) fn describe_net_rule(i: usize, r: &NetworkRule) -> String {
    let target = if r.hostname.is_empty() {
        format!("cidr {:?}", r.cidr)
    } else {
        format!("hostname {:?}", r.hostname)
    };
    format!(
        "network.rule[{i}] ({target}, {})",
        if rule_allows(r) { "allow" } else { "deny" }
    )
}

pub(super) fn check_network(p: &Charter, c: &Charter) -> Result<String, Refusal> {
    check_credentials(p, c)?;
    if !proxied(p) {
        return Ok("parent egress is unrestricted".into());
    }
    if !proxied(c) {
        return refuse(
            "network",
            "the child's egress is unrestricted (no default = \"deny\" and no endpoints) but the parent's goes through the egress gate",
        );
    }
    if p.network.strict_egress() && !c.network.strict_egress() {
        return refuse(
            "network",
            "the parent enforces egress strictly (default = \"deny\") but the child does not",
        );
    }
    if p.network.default == c.network.default
        && p.network.rules == c.network.rules
        && p.endpoints == c.endpoints
    {
        return Ok("identical egress rules and endpoints".into());
    }
    let patterns: Vec<String> = [p, c]
        .iter()
        .flat_map(|x| {
            x.network
                .rules
                .iter()
                .map(|r| r.hostname.as_str())
                .chain(x.endpoints.iter().map(|e| e.host.as_str()))
        })
        .map(norm_host)
        .filter(|h| !h.is_empty())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    if let Some(ipish) = patterns.iter().find(|h| ip_capable(h)) {
        return refuse(
            "network",
            format!(
                "hostname or endpoint {ipish:?} can match IP literals, which are only compared when the egress rules and endpoints are identical"
            ),
        );
    }
    let hosts = check_hostnames(p, c, &patterns)?;
    let ips = check_ip_cells(p, c)?;
    Ok(format!(
        "{hosts} hostname/port classes and {ips} IP ranges admitted no wider"
    ))
}

fn check_credentials(p: &Charter, c: &Charter) -> Result<(), Refusal> {
    for cred in &c.credentials {
        match p.credentials.iter().find(|x| x.name == cred.name) {
            Some(pc) if pc == cred => {}
            Some(_) => {
                return refuse(
                    "network",
                    format!(
                        "credential {:?} differs from the parent's credential of that name",
                        cred.name
                    ),
                );
            }
            None => {
                return refuse(
                    "network",
                    format!("credential {:?} is not one of the parent's", cred.name),
                );
            }
        }
    }
    Ok(())
}

/// Representative hostnames: every exact pattern, a fresh subdomain of
/// every wildcard, and a host no pattern matches. Every hostname matches
/// exactly the same patterns as one of these.
fn host_representatives(patterns: &[String]) -> Vec<String> {
    let mut fresh = String::from("rw-probe");
    while patterns.iter().any(|p| p.contains(fresh.as_str())) {
        fresh.push('x');
    }
    let mut reps: BTreeSet<String> = BTreeSet::new();
    for p in patterns {
        match p.strip_prefix("*.") {
            Some(suffix) => reps.insert(format!("{fresh}.{suffix}")),
            None => reps.insert(p.clone()),
        };
    }
    reps.insert(format!("{fresh}.invalid"));
    reps.into_iter().collect()
}

fn check_hostnames(p: &Charter, c: &Charter, patterns: &[String]) -> Result<usize, Refusal> {
    let mut ports: BTreeSet<u16> = p
        .endpoints
        .iter()
        .chain(&c.endpoints)
        .map(ep_port)
        .collect();
    let other = (1..=u16::MAX).find(|x| !ports.contains(x)).unwrap_or(1);
    ports.insert(other);
    let mut classes = 0;
    for host in host_representatives(patterns) {
        for &port in &ports {
            classes += 1;
            if !host_allowed(c, &host, port) {
                continue;
            }
            let pe = first_endpoint(p, &host, port);
            if !host_allowed(p, &host, port) {
                let why = match first_hostname(p, &host) {
                    Some((i, _)) => {
                        format!("the parent's {}", describe_net_rule(i, &p.network.rules[i]))
                    }
                    None => "the parent's allowlist".into(),
                };
                let how = match (first_hostname(c, &host), first_endpoint(c, &host, port)) {
                    (_, Some((i, _))) => format!("child endpoint[{i}]"),
                    (Some((i, _)), None) => {
                        format!("child {}", describe_net_rule(i, &c.network.rules[i]))
                    }
                    (None, None) => "the child".into(),
                };
                return refuse(
                    "network",
                    format!("{how} admits {host}:{port}, which {why} refuses"),
                );
            }
            let ce = first_endpoint(c, &host, port);
            match (ce, pe) {
                (Some((ci, ce)), Some((pi, pe))) => endpoint_subsumed(ce, pe).map_err(|why| Refusal {
                    dimension: "network",
                    reason: format!(
                        "child endpoint[{ci}] ({:?}) is broader than the parent's endpoint[{pi}] ({:?}) for {host}:{port}: {why}",
                        ce.name, pe.name
                    ),
                })?,
                (None, Some((pi, pe))) if !endpoint_unrestricted(pe) => {
                    return refuse(
                        "network",
                        format!(
                            "the child reaches {host}:{port} without the request rules, binaries, budget or credential of the parent's endpoint[{pi}] ({:?})",
                            pe.name
                        ),
                    );
                }
                (Some((ci, ce)), None) if !ce.credential.is_empty() => {
                    return refuse(
                        "network",
                        format!(
                            "child endpoint[{ci}] ({:?}) injects credential {:?} into {host}:{port}, where the parent injects none",
                            ce.name, ce.credential
                        ),
                    );
                }
                _ => {}
            }
        }
    }
    Ok(classes)
}

fn protocol(e: &Endpoint) -> &str {
    if e.protocol.is_empty() {
        "tcp"
    } else {
        e.protocol.as_str()
    }
}

fn audit_mode(e: &Endpoint) -> bool {
    e.mode == "audit"
}

/// An endpoint with nothing to enforce behaves like a plain allowlisted
/// host.
fn endpoint_unrestricted(e: &Endpoint) -> bool {
    protocol(e) == "tcp" && e.binaries.is_empty() && e.max_calls == 0 && e.credential.is_empty()
}

fn effect_rank(effect: &str) -> u8 {
    match effect {
        "read" => 0,
        "write" => 1,
        // Untagged counts as irreversible.
        _ => 2,
    }
}

fn same_matcher(a: &RequestRule, b: &RequestRule) -> bool {
    a.method == b.method && a.path == b.path && a.tool == b.tool
}

/// Within budget: unlimited only when the parent is unlimited.
fn budget_within(child: u64, parent: u64) -> bool {
    parent == 0 || (child > 0 && child <= parent)
}

fn endpoint_subsumed(c: &Endpoint, p: &Endpoint) -> Result<(), String> {
    if protocol(c) != protocol(p) {
        return Err(format!(
            "protocol {:?} differs from the parent's {:?}",
            protocol(c),
            protocol(p)
        ));
    }
    if audit_mode(c) && !audit_mode(p) {
        return Err("audit mode only records what the parent enforces".into());
    }
    if c.credential != p.credential && !c.credential.is_empty() {
        return Err(format!(
            "injects credential {:?} where the parent injects {:?}",
            c.credential, p.credential
        ));
    }
    if !p.binaries.is_empty() {
        if c.binaries.is_empty() {
            return Err("allows any binary where the parent lists binaries".into());
        }
        if let Some(b) = c.binaries.iter().find(|b| !p.binaries.contains(b)) {
            return Err(format!("allows binary {b:?} the parent does not"));
        }
    }
    if !budget_within(c.max_calls, p.max_calls) {
        return Err(format!(
            "max_calls {} exceeds the parent's {}",
            c.max_calls, p.max_calls
        ));
    }
    if !c.health_path.is_empty() && c.health_path != p.health_path {
        return Err(format!("adds health_path {:?}", c.health_path));
    }
    if let Some((i, d)) = p
        .deny
        .iter()
        .enumerate()
        .find(|(_, d)| !c.deny.iter().any(|x| same_matcher(x, d)))
    {
        return Err(format!(
            "drops the parent's deny[{i}] (method {:?}, path {:?}, tool {:?})",
            d.method, d.path, d.tool
        ));
    }
    if p.allow.is_empty() {
        return Ok(());
    }
    if c.allow.is_empty() {
        return Err(
            "has no allow rules (allowing every request) where the parent lists some".into(),
        );
    }
    if c.allow.len() > p.allow.len() {
        return Err(format!(
            "has {} allow rules; only a prefix of the parent's {} ordered allow rules is provably no broader",
            c.allow.len(),
            p.allow.len()
        ));
    }
    for (i, (ca, pa)) in c.allow.iter().zip(&p.allow).enumerate() {
        if !same_matcher(ca, pa) {
            return Err(format!(
                "allow[{i}] (method {:?}, path {:?}, tool {:?}) is not the parent's allow[{i}]; only a prefix of the parent's ordered allow rules is provably no broader",
                ca.method, ca.path, ca.tool
            ));
        }
        if effect_rank(&ca.effect) < effect_rank(&pa.effect) {
            return Err(format!(
                "allow[{i}] tags effect {:?}, weaker than the parent's {:?}",
                ca.effect, pa.effect
            ));
        }
        if !budget_within(ca.max_calls, pa.max_calls) {
            return Err(format!(
                "allow[{i}] max_calls {} exceeds the parent's {}",
                ca.max_calls, pa.max_calls
            ));
        }
    }
    Ok(())
}
