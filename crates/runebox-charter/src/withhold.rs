//! `[withhold]`: host files and values that must never be sent into a
//! Citadel.
//!
//! The Charter only names the rules; the control plane refuses a create or
//! a tool call that would carry a match into the sandbox, and lint warns
//! about Charter inputs that would be refused.

use std::path::Path;

use serde::{Deserialize, Serialize};

/// The built-in credential detectors `[withhold] detectors` may name. They
/// are the Chronicle scrubber's patterns, looked up by name.
pub const WITHHOLD_DETECTORS: &[&str] = &[
    "private-key",
    "jwt",
    "aws-access-key",
    "github-token",
    "slack-token",
    "google-api-key",
    "anthropic-key",
    "openai-key",
    "bearer-token",
];

/// Files and values a Citadel must never receive.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Withhold {
    /// Host path globs. A glob without `/` matches any path component
    /// (`.env`, `*.pem`, `id_*`); one with `/` is anchored at `/` or `~/`
    /// (`~/.aws`, `/etc/ssl/**`). A matching directory withholds everything
    /// under it. `*` and `?` stay within one component, `**` spans any.
    pub paths: Vec<String>,
    /// Built-in detectors to apply to values; absent means all of
    /// [`WITHHOLD_DETECTORS`], an empty list means none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detectors: Option<Vec<String>>,
    /// Extra value regexes (compiled by the control plane).
    pub patterns: Vec<String>,
}

impl Withhold {
    /// The first `paths` glob that withholds `path` (expected absolute),
    /// with `~/` in globs expanded against `home`.
    pub fn path_rule(&self, path: &Path, home: Option<&Path>) -> Option<&str> {
        let path = path.to_string_lossy();
        self.paths
            .iter()
            .map(String::as_str)
            .find(|g| path_matches(g, &path, home))
    }

    pub(crate) fn validate(&self) -> Result<(), String> {
        for (i, p) in self.paths.iter().enumerate() {
            let t = p.trim();
            if t.is_empty() || t == "~" || t == "/" {
                return Err(format!(
                    "withhold.paths[{i}]: {p:?} is not a usable glob (name a file or directory)"
                ));
            }
        }
        for (i, d) in self.detectors.iter().flatten().enumerate() {
            if !WITHHOLD_DETECTORS.contains(&d.as_str()) {
                return Err(format!(
                    "withhold.detectors[{i}]: unknown detector {d:?} (want one of {})",
                    WITHHOLD_DETECTORS.join(", ")
                ));
            }
        }
        for (i, p) in self.patterns.iter().enumerate() {
            if p.trim().is_empty() {
                return Err(format!("withhold.patterns[{i}]: empty pattern"));
            }
        }
        Ok(())
    }
}

fn segments(s: &str) -> Vec<&str> {
    s.split('/')
        .filter(|c| !c.is_empty() && *c != ".")
        .collect()
}

/// Reports whether glob `pattern` withholds `path`. See [`Withhold::paths`].
pub fn path_matches(pattern: &str, path: &str, home: Option<&Path>) -> bool {
    let pattern = pattern.trim();
    let expanded;
    let pattern = match pattern.strip_prefix("~/") {
        Some(rest) => {
            let Some(home) = home else {
                return false;
            };
            expanded = format!("{}/{rest}", home.to_string_lossy());
            expanded.as_str()
        }
        None => pattern,
    };
    let anchored = pattern.starts_with('/');
    if anchored && !path.starts_with('/') {
        return false;
    }
    let mut pat = Vec::new();
    if !anchored {
        pat.push("**");
    }
    pat.extend(segments(pattern));
    // A match on a directory withholds its contents.
    pat.push("**");
    segments_match(&pat, &segments(path))
}

fn segments_match(p: &[&str], s: &[&str]) -> bool {
    match p.split_first() {
        None => s.is_empty(),
        Some((&"**", rest)) => (0..=s.len()).any(|k| segments_match(rest, &s[k..])),
        Some((seg, rest)) => s.split_first().is_some_and(|(first, srest)| {
            component_matches(seg, first) && segments_match(rest, srest)
        }),
    }
}

/// `*` and `?` glob over one path component.
fn component_matches(pattern: &str, s: &str) -> bool {
    let (p, t): (Vec<char>, Vec<char>) = (pattern.chars().collect(), s.chars().collect());
    let (mut pi, mut ti) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some((pi, ti));
            pi += 1;
        } else if let Some((sp, st)) = star {
            pi = sp + 1;
            ti = st + 1;
            star = Some((sp, st + 1));
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|&c| c == '*')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn globs_without_slash_match_any_component() {
        assert!(path_matches(".env", "/srv/app/.env", None));
        assert!(path_matches(".env", "/srv/.env/inner", None));
        assert!(path_matches("*.pem", "/srv/certs/server.pem", None));
        assert!(path_matches("id_*", "/home/u/.ssh/id_ed25519", None));
        assert!(path_matches("id_*", "relative/id_rsa", None));
        assert!(!path_matches(".env", "/srv/app/.env.example", None));
        assert!(!path_matches("*.pem", "/srv/certs/server.pem.txt", None));
    }

    #[test]
    fn anchored_globs_and_home() {
        let home = Path::new("/home/u");
        assert!(path_matches(
            "~/.aws",
            "/home/u/.aws/credentials",
            Some(home)
        ));
        assert!(path_matches("~/.aws/**", "/home/u/.aws/config", Some(home)));
        assert!(!path_matches(
            "~/.aws",
            "/home/other/.aws/credentials",
            Some(home)
        ));
        assert!(!path_matches("~/.aws", "/home/u/.aws", None));
        assert!(path_matches("/etc/ssl/**", "/etc/ssl/private/key", None));
        assert!(path_matches("/etc/*/private", "/etc/ssl/private/key", None));
        assert!(!path_matches("/etc/ssl", "etc/ssl/key", None));
        assert!(path_matches(
            "config/*.key",
            "/srv/app/config/tls.key",
            None
        ));
        assert!(!path_matches(
            "config/*.key",
            "/srv/app/config/sub/tls.key",
            None
        ));
    }

    #[test]
    fn path_rule_reports_the_first_glob() {
        let w = Withhold {
            paths: vec!["*.pem".into(), ".env".into()],
            ..Withhold::default()
        };
        assert_eq!(w.path_rule(Path::new("/a/.env"), None), Some(".env"));
        assert_eq!(w.path_rule(Path::new("/a/main.rs"), None), None);
    }

    #[test]
    fn parses_from_toml() {
        let c: crate::Charter = toml::from_str(
            "[withhold]\npaths = [\".env\", \"~/.aws\"]\ndetectors = [\"private-key\"]\npatterns = [\"ACME-[0-9]+\"]\n",
        )
        .expect("parse");
        let w = c.withhold.expect("withhold");
        assert_eq!(w.paths, [".env", "~/.aws"]);
        assert_eq!(w.detectors, Some(vec!["private-key".to_owned()]));
        let c: crate::Charter = toml::from_str("[withhold]\npaths = [\".env\"]\n").expect("parse");
        assert_eq!(c.withhold.expect("withhold").detectors, None);
        assert!(toml::from_str::<crate::Charter>("[withhold]\nfiles = []\n").is_err());
    }

    #[test]
    fn validation() {
        let ok = Withhold {
            paths: vec![".env".into()],
            detectors: Some(vec!["private-key".into()]),
            patterns: vec!["ACME-[0-9]+".into()],
        };
        assert_eq!(ok.validate(), Ok(()));
        for bad in [
            Withhold {
                paths: vec![" ".into()],
                ..Withhold::default()
            },
            Withhold {
                paths: vec!["~".into()],
                ..Withhold::default()
            },
            Withhold {
                detectors: Some(vec!["nope".into()]),
                ..Withhold::default()
            },
            Withhold {
                patterns: vec![String::new()],
                ..Withhold::default()
            },
        ] {
            assert!(bad.validate().is_err(), "{bad:?}");
        }
    }
}
