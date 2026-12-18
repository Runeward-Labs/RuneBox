//! `[withhold]` enforcement: host files and values the Charter withholds
//! are refused before they reach a Citadel.
//!
//! Paths are matched by the Charter's globs; values by the Chronicle
//! scrubber's named detectors plus the Charter's own regexes. A refusal
//! names the rule and the input (a Charter field, a path), never the value.

use std::path::{Path, PathBuf};

use regex::Regex;
use runebox_charter::{Charter, Withhold};
use runebox_ledger::{Event, detect_secret};

use crate::error::{Error, Result};
use crate::manager::{Manager, blocking};

/// A compiled `[withhold]` section.
#[derive(Debug, Clone)]
pub(crate) struct WithholdScan {
    rules: Withhold,
    patterns: Vec<(usize, Regex)>,
    home: Option<PathBuf>,
}

impl WithholdScan {
    /// Compiles the Charter's section; `None` when it has none.
    pub(crate) fn from_charter(c: &Charter) -> Result<Option<Self>> {
        let Some(rules) = &c.withhold else {
            return Ok(None);
        };
        let patterns = rules
            .patterns
            .iter()
            .enumerate()
            .map(|(i, p)| {
                Regex::new(p.trim())
                    .map(|re| (i, re))
                    .map_err(|e| Error::other(format!("withhold.patterns[{i}]: {e}")))
            })
            .collect::<Result<_>>()?;
        Ok(Some(Self {
            rules: rules.clone(),
            patterns,
            home: std::env::home_dir().filter(|h| !h.as_os_str().is_empty()),
        }))
    }

    /// The rule a value trips, such as `detector "private-key"`.
    pub(crate) fn value_rule(&self, s: &str) -> Option<String> {
        if s.is_empty() {
            return None;
        }
        if let Some(name) = detect_secret(s, self.rules.detectors.as_deref()) {
            return Some(format!("detector {name:?}"));
        }
        self.patterns
            .iter()
            .find(|(_, re)| re.is_match(s))
            .map(|(i, _)| format!("withhold.patterns[{i}]"))
    }

    /// The rule a host path trips, such as `path ".env"`.
    pub(crate) fn path_rule(&self, p: &Path) -> Option<String> {
        let abs = std::path::absolute(p).unwrap_or_else(|_| p.to_path_buf());
        self.rules
            .path_rule(&abs, self.home.as_deref())
            .map(|g| format!("path {g:?}"))
    }

    /// Checks what a create sends from the host: `[[file]]` sources and
    /// bodies, literal `[[env]]` values not marked secret, and every entry
    /// of the `copy_from` tree (paths only). Declared secrets are the
    /// sanctioned way to hand a Citadel a credential and are not scanned.
    pub(crate) fn check_create(&self, c: &Charter, seed_dir: Option<&Path>) -> Result<()> {
        for (i, f) in c.files.iter().enumerate() {
            if !f.file.is_empty() {
                let src = runebox_backend::expand_home(&f.file);
                if let Some(rule) = self.path_rule(&src) {
                    return Err(refusal(&format!("file[{i}] source {:?}", f.file), &rule));
                }
                // An unreadable source fails later, in the backend.
                if let Ok(b) = std::fs::read(&src)
                    && let Some(rule) = self.value_rule(&String::from_utf8_lossy(&b))
                {
                    return Err(refusal(&format!("file[{i}] source {:?}", f.file), &rule));
                }
            }
            if let Some(rule) = self.value_rule(&f.content) {
                return Err(refusal(&format!("file[{i}] content"), &rule));
            }
        }
        for e in c.env.iter().filter(|e| !e.is_secret()) {
            if let Some(rule) = self.value_rule(&e.value) {
                return Err(refusal(
                    &format!(
                        "env {:?} (mark it secret = true if it is meant to go in)",
                        e.name
                    ),
                    &rule,
                ));
            }
        }
        if let Some(root) = seed_dir {
            self.check_tree(root)?;
        }
        Ok(())
    }

    /// Walks `root` without following symlinks and refuses the first
    /// withheld entry. An unreadable directory is left to the backend copy.
    fn check_tree(&self, root: &Path) -> Result<()> {
        let mut stack = vec![root.to_path_buf()];
        while let Some(dir) = stack.pop() {
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if let Some(rule) = self.path_rule(&path) {
                    let rel = path.strip_prefix(root).unwrap_or(&path);
                    return Err(refusal(
                        &format!("copy_from entry {:?}", rel.display().to_string()),
                        &rule,
                    ));
                }
                if entry.file_type().is_ok_and(|t| t.is_dir()) {
                    stack.push(path);
                }
            }
        }
        Ok(())
    }
}

fn refusal(what: &str, rule: &str) -> Error {
    Error::forbidden(format!(
        "withhold: {what} matches {rule}; refusing to send it into the citadel"
    ))
}

impl Manager {
    /// Runs the create-time scan for `c` off the async runtime and
    /// chronicles a refusal.
    pub(crate) async fn check_withheld_create(
        &self,
        c: &Charter,
        seed_dir: Option<PathBuf>,
        owner: &str,
        actor: &str,
    ) -> Result<()> {
        let Some(scan) = WithholdScan::from_charter(c)? else {
            return Ok(());
        };
        let charter = c.clone();
        let res = blocking(move || scan.check_create(&charter, seed_dir.as_deref())).await;
        if let Err(e) = &res {
            let mut ev = Event {
                profile: c.name.clone(),
                tool: "sandbox".into(),
                action: "create".into(),
                verdict: runebox_charter::Verdict::Deny.as_str().into(),
                exit_code: -1,
                ..Event::default()
            };
            ev.meta.insert("reason".into(), e.to_string());
            ev.meta.insert("withhold".into(), "refused".into());
            if !actor.is_empty() {
                ev.meta.insert("actor".into(), actor.to_owned());
            }
            if !owner.is_empty() {
                ev.meta.insert("tenant".into(), owner.to_owned());
            }
            runebox_obs::record_action("sandbox", runebox_charter::Verdict::Deny.as_str(), 0);
            self.append_audit(ev).await;
        }
        res
    }
}

#[cfg(test)]
mod tests {
    use runebox_charter::{EnvVar, File};

    use super::*;

    fn charter(w: Withhold) -> Charter {
        Charter {
            withhold: Some(w),
            ..Charter::default()
        }
    }

    fn pem() -> String {
        "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n".into()
    }

    fn scan(c: &Charter) -> WithholdScan {
        WithholdScan::from_charter(c)
            .expect("compile")
            .expect("section")
    }

    #[test]
    fn detector_names_match_the_ledger() {
        assert_eq!(
            runebox_charter::WITHHOLD_DETECTORS,
            runebox_ledger::secret_detector_names().as_slice()
        );
    }

    #[test]
    fn no_section_no_scan_and_bad_regex_fails() {
        assert!(
            WithholdScan::from_charter(&Charter::default())
                .expect("ok")
                .is_none()
        );
        let c = charter(Withhold {
            patterns: vec!["(".into()],
            ..Withhold::default()
        });
        let err = WithholdScan::from_charter(&c).expect_err("bad regex");
        assert!(err.to_string().contains("withhold.patterns[0]"), "{err}");
    }

    #[test]
    fn file_sources_and_bodies() {
        let dir = tempfile::tempdir().expect("tempdir");
        let key = dir.path().join("id_ed25519");
        std::fs::write(&key, pem()).expect("write");
        let plain = dir.path().join("deploy.txt");
        std::fs::write(&plain, pem()).expect("write");

        // A withheld source path, refused by name.
        let mut c = charter(Withhold {
            paths: vec!["id_*".into()],
            detectors: Some(Vec::new()),
            ..Withhold::default()
        });
        c.files = vec![File {
            path: "k".into(),
            file: key.display().to_string(),
            ..File::default()
        }];
        let err = scan(&c).check_create(&c, None).expect_err("path");
        let msg = err.to_string();
        assert!(msg.contains(r#"path "id_*""#), "{msg}");
        assert!(!msg.contains("AAAA"), "{msg}");
        assert_eq!(err.client_status(), Some(403));

        // A source whose body holds a private key.
        let mut c = charter(Withhold::default());
        c.files = vec![File {
            path: "k".into(),
            file: plain.display().to_string(),
            ..File::default()
        }];
        let msg = scan(&c)
            .check_create(&c, None)
            .expect_err("body")
            .to_string();
        assert!(msg.contains(r#"detector "private-key""#), "{msg}");

        // Inline content, and a custom pattern.
        let mut c = charter(Withhold {
            patterns: vec!["ACME-[0-9]{6}".into()],
            ..Withhold::default()
        });
        c.files = vec![File {
            path: "k".into(),
            content: "id=ACME-123456".into(),
            ..File::default()
        }];
        let msg = scan(&c)
            .check_create(&c, None)
            .expect_err("inline")
            .to_string();
        assert!(
            msg.contains("file[0] content matches withhold.patterns[0]"),
            "{msg}"
        );
        assert!(!msg.contains("123456"), "{msg}");

        c.files[0].content = "nothing to see".into();
        scan(&c).check_create(&c, None).expect("clean");
    }

    #[test]
    fn env_literals_but_not_declared_secrets() {
        let aws = format!("AKIA{}", "Q".repeat(16));
        let mut c = charter(Withhold::default());
        c.env = vec![EnvVar {
            name: "KEY".into(),
            value: aws.clone(),
            ..EnvVar::default()
        }];
        let msg = scan(&c)
            .check_create(&c, None)
            .expect_err("env")
            .to_string();
        assert!(msg.contains(r#"env "KEY""#), "{msg}");
        assert!(msg.contains("aws-access-key"), "{msg}");
        assert!(!msg.contains(&aws), "{msg}");
        c.env[0].secret = true;
        scan(&c).check_create(&c, None).expect("declared secret");
    }

    #[test]
    fn copy_from_tree() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir_all(dir.path().join("src/conf")).expect("mkdir");
        std::fs::write(dir.path().join("src/main.rs"), "fn main() {}").expect("write");
        let c = charter(Withhold {
            paths: vec![".env".into(), "*.pem".into()],
            ..Withhold::default()
        });
        scan(&c).check_create(&c, Some(dir.path())).expect("clean");
        std::fs::write(dir.path().join("src/conf/tls.pem"), "x").expect("write");
        let msg = scan(&c)
            .check_create(&c, Some(dir.path()))
            .expect_err("pem")
            .to_string();
        assert!(
            msg.contains(r#"copy_from entry "src/conf/tls.pem""#),
            "{msg}"
        );
        assert!(msg.contains(r#"path "*.pem""#), "{msg}");
    }

    #[test]
    fn values() {
        let c = charter(Withhold {
            detectors: Some(vec!["github-token".into()]),
            ..Withhold::default()
        });
        let s = scan(&c);
        assert_eq!(
            s.value_rule(&format!("token ghp_{}", "a".repeat(36))),
            Some(r#"detector "github-token""#.into())
        );
        // Only the named detectors apply.
        assert_eq!(s.value_rule(&pem()), None);
        assert_eq!(s.value_rule(""), None);
    }
}
