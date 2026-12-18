//! Rationing: resource caps and loop detection.

use std::fmt;

use runebox_charter::{Charter, parse_go_duration};

use super::{Refusal, refuse};

fn duration_nanos(field: &str, raw: &str) -> Result<i64, Refusal> {
    if raw.trim().is_empty() {
        return Ok(0);
    }
    parse_go_duration(raw.trim())
        .map(|n| n.max(0))
        .map_err(|e| Refusal {
            dimension: "rationing",
            reason: format!("{field} {raw:?}: {e}"),
        })
}

/// The container memory parser (`512m`, `2g`); unparsable is unlimited, as
/// for the backend.
fn memory_bytes(raw: &str) -> i64 {
    let s = raw.trim();
    let Some(last) = s.chars().last() else {
        return 0;
    };
    let (mult, num): (i64, &str) = match last {
        'k' | 'K' => (1 << 10, &s[..s.len() - 1]),
        'm' | 'M' => (1 << 20, &s[..s.len() - 1]),
        'g' | 'G' => (1 << 30, &s[..s.len() - 1]),
        't' | 'T' => (1 << 40, &s[..s.len() - 1]),
        _ => (1, s),
    };
    num.trim()
        .parse::<i64>()
        .ok()
        .filter(|n| *n >= 0)
        .and_then(|n| n.checked_mul(mult))
        .unwrap_or(0)
}

fn cap_within<T: PartialOrd + Default + fmt::Display + Copy>(
    field: &str,
    child: T,
    parent: T,
) -> Result<(), Refusal> {
    let zero = T::default();
    if parent > zero && !(child > zero && child <= parent) {
        let shown = if child > zero {
            child.to_string()
        } else {
            "unlimited".into()
        };
        return refuse(
            "rationing",
            format!("{field} {shown} exceeds the parent's {parent}"),
        );
    }
    Ok(())
}

pub(super) fn check_rationing(p: &Charter, c: &Charter) -> Result<String, Refusal> {
    let (lp, lc) = (&p.limits, &c.limits);
    cap_within(
        "wall_clock (ns)",
        duration_nanos("wall_clock", &lc.wall_clock)?,
        duration_nanos("wall_clock", &lp.wall_clock)?,
    )?;
    cap_within("max_execs", lc.max_execs, lp.max_execs)?;
    cap_within(
        "memory (bytes)",
        memory_bytes(&lc.memory),
        memory_bytes(&lp.memory),
    )?;
    cap_within("cpus", lc.cpus, lp.cpus)?;
    cap_within("egress_requests", lc.egress_requests, lp.egress_requests)?;
    cap_within("max_tokens", lc.max_tokens, lp.max_tokens)?;
    cap_within("max_cost_usd", lc.max_cost_usd, lp.max_cost_usd)?;
    let pw = duration_nanos("loop_window", &lp.loop_window)?;
    if pw > 0 && lp.loop_threshold > 0 {
        let cw = duration_nanos("loop_window", &lc.loop_window)?;
        if cw < pw || lc.loop_threshold <= 0 || lc.loop_threshold > lp.loop_threshold {
            return refuse(
                "rationing",
                format!(
                    "loop detection ({} failures in {:?}) is less sensitive than the parent's ({} in {:?})",
                    lc.loop_threshold, lc.loop_window, lp.loop_threshold, lp.loop_window
                ),
            );
        }
    }
    Ok("every parent cap kept or tightened".into())
}
