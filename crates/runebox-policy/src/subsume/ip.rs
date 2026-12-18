//! IP containment of the egress gate's CIDR rules.

use std::collections::BTreeSet;
use std::net::IpAddr;

use runebox_charter::Charter;

use super::network::{default_allows, describe_net_rule, rule_allows};
use super::{Refusal, refuse};

/// A parsed CIDR as an inclusive range in its family (v4 in the low 32
/// bits).
#[derive(Debug, Clone, Copy)]
struct Net {
    v6: bool,
    lo: u128,
    hi: u128,
}

fn parse_cidr(s: &str) -> Option<Net> {
    let (addr, prefix) = s.split_once('/')?;
    let addr: IpAddr = addr.parse().ok()?;
    let prefix: u32 = prefix.parse().ok()?;
    // Only canonical spellings, so the egress proxy's parser is certain to
    // read the same network.
    if format!("{addr}/{prefix}") != s {
        return None;
    }
    let (v6, bits, value) = match addr {
        IpAddr::V4(a) => (false, 32, u128::from(u32::from(a))),
        IpAddr::V6(a) => (true, 128, u128::from(a)),
    };
    if prefix > bits {
        return None;
    }
    let host_bits = bits - prefix;
    let mask: u128 = if host_bits == 128 {
        u128::MAX
    } else {
        (1u128 << host_bits) - 1
    };
    let lo = value & !mask;
    Some(Net {
        v6,
        lo,
        hi: lo | mask,
    })
}

const V4_MAPPED_LO: u128 = 0xffff_0000_0000;
const V4_MAPPED_HI: u128 = 0xffff_ffff_ffff;

pub(super) fn check_ip_cells(p: &Charter, c: &Charter) -> Result<usize, Refusal> {
    let mut nets: Vec<Vec<(usize, Net, bool)>> = Vec::new();
    for x in [p, c] {
        let mut v = Vec::new();
        for (i, r) in x.network.rules.iter().enumerate() {
            if r.cidr.is_empty() {
                continue;
            }
            let Some(n) = parse_cidr(&r.cidr) else {
                return refuse(
                    "network",
                    format!(
                        "{} is not a canonical CIDR, so its effect cannot be compared",
                        describe_net_rule(i, r)
                    ),
                );
            };
            v.push((i, n, rule_allows(r)));
        }
        nets.push(v);
    }
    let decide = |set: &[(usize, Net, bool)], x: &Charter, v6: bool, ip: u128| {
        set.iter()
            .find(|(_, n, _)| n.v6 == v6 && n.lo <= ip && ip <= n.hi)
            .map_or((None, default_allows(x)), |(i, _, a)| (Some(*i), *a))
    };
    let mut ranges = 0;
    for v6 in [false, true] {
        let max = if v6 { u128::MAX } else { u128::from(u32::MAX) };
        let mut points: BTreeSet<u128> = BTreeSet::from([0]);
        if v6 {
            points.insert(V4_MAPPED_LO);
            points.insert(V4_MAPPED_HI + 1);
        }
        for (_, n, _) in nets.iter().flatten().filter(|(_, n, _)| n.v6 == v6) {
            points.insert(n.lo);
            if n.hi < max {
                points.insert(n.hi + 1);
            }
        }
        for ip in points {
            // IPv4-mapped IPv6 addresses are canonicalised to IPv4 by the
            // gate; the IPv4 pass covers them.
            if v6 && (V4_MAPPED_LO..=V4_MAPPED_HI).contains(&ip) {
                continue;
            }
            ranges += 1;
            let (ci, ca) = decide(&nets[1], c, v6, ip);
            let (pi, pa) = decide(&nets[0], p, v6, ip);
            if ca && !pa {
                let addr = if v6 {
                    IpAddr::from(ip.to_be_bytes())
                } else {
                    IpAddr::from((ip as u32).to_be_bytes())
                };
                let how = match ci {
                    Some(i) => format!("child {}", describe_net_rule(i, &c.network.rules[i])),
                    None => "the child's default = \"allow\"".into(),
                };
                let why = match pi {
                    Some(i) => {
                        format!("the parent's {}", describe_net_rule(i, &p.network.rules[i]))
                    }
                    None => "the parent's default".into(),
                };
                return refuse(
                    "network",
                    format!("{how} admits IP {addr}, which {why} refuses"),
                );
            }
        }
    }
    Ok(ranges)
}
