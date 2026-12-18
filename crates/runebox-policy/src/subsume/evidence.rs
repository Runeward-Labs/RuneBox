//! Secrets and evidence: `[[env]]`, `[[file]]`, the Chronicle sink and
//! `[withhold]`.

use std::collections::BTreeSet;

use runebox_charter::Charter;

use super::{Refusal, refuse};

pub(super) fn check_secrets(p: &Charter, c: &Charter) -> Result<String, Refusal> {
    for e in &c.env {
        if !p.env.contains(e) {
            return refuse(
                "secrets",
                format!(
                    "env {:?} is not one of the parent's [[env]] entries",
                    e.name
                ),
            );
        }
    }
    for f in &c.files {
        if !p.files.contains(f) {
            return refuse(
                "secrets",
                format!(
                    "file {:?} is not one of the parent's [[file]] entries",
                    f.path
                ),
            );
        }
    }
    Ok(format!(
        "{} env and {} file entries from the parent",
        c.env.len(),
        c.files.len()
    ))
}

pub(super) fn check_chronicle(p: &Charter, c: &Charter) -> Result<String, Refusal> {
    if p.audit.sink != c.audit.sink {
        return refuse(
            "chronicle",
            format!(
                "chronicle.sink {:?} differs from the parent's {:?}",
                c.audit.sink, p.audit.sink
            ),
        );
    }
    if p.audit.redact_enabled() && !c.audit.redact_enabled() {
        return refuse(
            "chronicle",
            "the child disables redaction; the parent redacts",
        );
    }
    let mine: BTreeSet<&str> = c.audit.scrub_patterns.iter().map(|s| s.trim()).collect();
    if let Some(missing) = p
        .audit
        .scrub_patterns
        .iter()
        .map(|s| s.trim())
        .find(|s| !s.is_empty() && !mine.contains(s))
    {
        return refuse(
            "chronicle",
            format!("drops the parent's scrub pattern {missing:?}"),
        );
    }
    Ok("same sink, redaction and scrub patterns kept".into())
}

pub(super) fn check_withhold(p: &Charter, c: &Charter) -> Result<String, Refusal> {
    let Some(pw) = &p.withhold else {
        return Ok("parent withholds nothing".into());
    };
    if !withholds_at_least(pw, c.withhold.as_ref()) {
        return refuse(
            "withhold",
            "the child does not withhold every path, detector and pattern the parent withholds",
        );
    }
    Ok("every parent withhold rule kept".into())
}

/// Reports whether `child` withholds everything `parent` does. Absent
/// detectors mean all of them.
fn withholds_at_least(
    parent: &runebox_charter::Withhold,
    child: Option<&runebox_charter::Withhold>,
) -> bool {
    let Some(child) = child else {
        return false;
    };
    let detectors = match (&parent.detectors, &child.detectors) {
        (_, None) => true,
        (None, Some(_)) => false,
        (Some(p), Some(c)) => p.iter().all(|d| c.contains(d)),
    };
    detectors
        && parent.paths.iter().all(|g| child.paths.contains(g))
        && parent.patterns.iter().all(|r| child.patterns.contains(r))
}
