//! Containment: isolation floor, host, filesystem, process identity and
//! added capabilities.

use runebox_charter::{Charter, IsolationLevel};

use super::{Refusal, refuse};

fn floor(c: &Charter) -> Result<IsolationLevel, Refusal> {
    if c.isolation.is_unset() {
        return Ok(IsolationLevel::Process);
    }
    c.isolation.minimum_level().ok_or_else(|| Refusal {
        dimension: "isolation",
        reason: format!("unknown isolation.minimum {:?}", c.isolation.minimum),
    })
}

pub(super) fn check_isolation(p: &Charter, c: &Charter) -> Result<String, Refusal> {
    let (fp, fc) = (floor(p)?, floor(c)?);
    if fc < fp {
        return refuse(
            "isolation",
            format!(
                "the child's floor ({}) is weaker than the parent's ({})",
                fc.as_str(),
                fp.as_str()
            ),
        );
    }
    Ok(format!("floor {} >= {}", fc.as_str(), fp.as_str()))
}

pub(super) fn check_host(p: &Charter, c: &Charter) -> Result<String, Refusal> {
    let (hp, hc) = (&p.host, &c.host);
    let same = [
        ("host.type", hp.host_type.as_str(), hc.host_type.as_str()),
        ("host.name", hp.name.as_str(), hc.name.as_str()),
        ("host.image", hp.image.as_str(), hc.image.as_str()),
        ("host.user", hp.user.as_str(), hc.user.as_str()),
        ("host.runtime", hp.runtime.as_str(), hc.runtime.as_str()),
        (
            "host.runtime_class",
            hp.runtime_class.as_str(),
            hc.runtime_class.as_str(),
        ),
        ("host.seccomp", hp.seccomp.as_str(), hc.seccomp.as_str()),
        ("host.apparmor", hp.apparmor.as_str(), hc.apparmor.as_str()),
    ];
    for (field, a, b) in same {
        if a != b {
            return refuse(
                "host",
                format!(
                    "{field} {b:?} differs from the parent's {a:?}; the sandbox boundary must be unchanged"
                ),
            );
        }
    }
    if hp.command != hc.command {
        return refuse(
            "host",
            "host.command differs from the parent's; an entrypoint runs outside policy",
        );
    }
    if !hc.copy_from.is_empty() && hc.copy_from != hp.copy_from {
        return refuse(
            "host",
            format!(
                "host.copy_from {:?} copies host files the parent does not",
                hc.copy_from
            ),
        );
    }
    if hp.read_only && !hc.read_only {
        return refuse(
            "host",
            "the parent's root filesystem is read-only; the child's is not",
        );
    }
    Ok("same boundary".into())
}

/// Splits an absolute path into segments; `None` for a relative path or
/// one with `.`/`..` segments, whose meaning cannot be compared.
fn path_segments(p: &str) -> Option<Vec<&str>> {
    let rest = p.strip_prefix('/')?;
    let segs: Vec<&str> = rest.split('/').filter(|s| !s.is_empty()).collect();
    if segs.iter().any(|s| *s == "." || *s == "..") {
        return None;
    }
    Some(segs)
}

/// Whether `path` is `base` or beneath it.
fn beneath(path: &str, base: &str) -> bool {
    match (path_segments(path), path_segments(base)) {
        (Some(p), Some(b)) => p.len() >= b.len() && p[..b.len()] == b[..],
        _ => false,
    }
}

fn workdir(c: &Charter) -> &str {
    if c.host.workdir.is_empty() {
        "/workspace"
    } else {
        &c.host.workdir
    }
}

fn landlock_rank(mode: &str) -> u8 {
    match mode {
        "off" => 0,
        "required" => 2,
        _ => 1,
    }
}

pub(super) fn check_filesystem(p: &Charter, c: &Charter) -> Result<String, Refusal> {
    let Some(pf) = p.filesystem.as_ref().filter(|f| f.landlock != "off") else {
        return Ok("parent filesystem is unconfined".into());
    };
    let Some(cf) = c.filesystem.as_ref() else {
        return refuse(
            "filesystem",
            "the parent confines the filesystem; the child has no [filesystem]",
        );
    };
    if landlock_rank(&cf.landlock) < landlock_rank(&pf.landlock) {
        return refuse(
            "filesystem",
            format!(
                "landlock {:?} is weaker than the parent's {:?}",
                cf.landlock, pf.landlock
            ),
        );
    }
    let mut rw: Vec<&str> = pf.read_write.iter().map(String::as_str).collect();
    if pf.include_workdir {
        rw.push(workdir(p));
    }
    let mut readable = rw.clone();
    readable.extend(pf.read_only.iter().map(String::as_str));
    let mut child_rw: Vec<(String, &str)> = cf
        .read_write
        .iter()
        .map(|x| (format!("read_write {x:?}"), x.as_str()))
        .collect();
    if cf.include_workdir {
        child_rw.push((format!("include_workdir ({:?})", workdir(c)), workdir(c)));
    }
    for (what, path) in &child_rw {
        if !rw.iter().any(|b| beneath(path, b)) {
            return refuse(
                "filesystem",
                format!("{what} is not beneath a path the parent may write"),
            );
        }
    }
    for path in &cf.read_only {
        if !readable.iter().any(|b| beneath(path, b)) {
            return refuse(
                "filesystem",
                format!("read_only {path:?} is not beneath a path the parent may read"),
            );
        }
    }
    Ok("grants beneath the parent's".into())
}

pub(super) fn check_process(p: &Charter, c: &Charter) -> Result<String, Refusal> {
    let Some(pp) = &p.process else {
        return Ok("parent sets no identity".into());
    };
    let empty = runebox_charter::Process::default();
    let cp = c.process.as_ref().unwrap_or(&empty);
    for (field, a, b) in [
        ("run_as_user", &pp.run_as_user, &cp.run_as_user),
        ("run_as_group", &pp.run_as_group, &cp.run_as_group),
    ] {
        if !a.is_empty() && a != b {
            return refuse(
                "process",
                format!("process.{field} {b:?} differs from the parent's {a:?}"),
            );
        }
    }
    Ok("same identity".into())
}

pub(super) fn check_features(p: &Charter, c: &Charter) -> Result<String, Refusal> {
    if c.persists_workspace() && !p.persists_workspace() {
        return refuse(
            "workspace",
            "the child persists its workspace; the parent does not",
        );
    }
    if c.schedule_self_service() && !p.schedule_self_service() {
        return refuse(
            "schedule",
            "the child lets agents schedule their own runs; the parent does not",
        );
    }
    if c.ide.enabled && !p.ide.enabled {
        return refuse(
            "ide",
            "the child enables the browser IDE; the parent does not",
        );
    }
    Ok("no added workspace, schedule or IDE capability".into())
}
