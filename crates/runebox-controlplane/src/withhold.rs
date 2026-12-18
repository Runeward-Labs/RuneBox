//! `[withhold]` enforcement: host files and values the Charter withholds
//! are refused before they reach a Citadel.
//!
//! Paths are matched by the Charter's globs; values by the Chronicle
//! scrubber's named detectors plus the Charter's own regexes. A refusal
//! names the rule and the input (a Charter field, a path), never the value.

use std::io::Read;
use std::path::{Path, PathBuf};

use regex::Regex;
use runebox_charter::{Charter, Withhold};
use runebox_ledger::{Event, detect_secret};

use crate::error::{Error, Result};
use crate::manager::{Manager, blocking};

/// The largest `copy_from` file whose contents are scanned. A larger text
/// file is refused rather than sent unscanned.
const MAX_SCAN_BYTES: u64 = 16 << 20;

/// How much of an oversized file is read to tell binary from text.
const BINARY_SNIFF_BYTES: u64 = 8 << 10;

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

    /// Whether any value rule is active (a detector or a pattern).
    fn has_value_rules(&self) -> bool {
        self.rules.detectors.as_ref().is_none_or(|d| !d.is_empty()) || !self.patterns.is_empty()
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
    /// of the `copy_from` tree (names and regular file contents). Declared secrets are the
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
    /// withheld entry name or regular file body. An unreadable directory or
    /// file is left to the backend copy.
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
                let Ok(ft) = entry.file_type() else {
                    continue;
                };
                if ft.is_dir() {
                    stack.push(path);
                } else if ft.is_file() {
                    let rel = path.strip_prefix(root).unwrap_or(&path);
                    let what = format!("copy_from file {:?}", rel.display().to_string());
                    match self.file_body_rule(&path) {
                        Body::Clean => {}
                        Body::Match(rule) => return Err(refusal(&what, &rule)),
                        Body::TooLarge => {
                            return Err(Error::forbidden(format!(
                                "withhold: {what} is over the {} MiB scan limit; \
                                 refusing to send it into the citadel unscanned",
                                MAX_SCAN_BYTES >> 20
                            )));
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

/// What a `copy_from` file body scan found.
enum Body {
    Clean,
    Match(String),
    TooLarge,
}

impl WithholdScan {
    /// Scans a regular file's contents. Files holding a NUL byte are binary
    /// and skipped; a text file over [`MAX_SCAN_BYTES`] is `TooLarge`.
    fn file_body_rule(&self, path: &Path) -> Body {
        if !self.has_value_rules() {
            return Body::Clean;
        }
        let Ok(mut f) = std::fs::File::open(path) else {
            return Body::Clean;
        };
        let Ok(len) = f.metadata().map(|m| m.len()) else {
            return Body::Clean;
        };
        let mut buf = Vec::new();
        if len > MAX_SCAN_BYTES {
            if (&mut f)
                .take(BINARY_SNIFF_BYTES)
                .read_to_end(&mut buf)
                .is_ok()
                && buf.contains(&0)
            {
                return Body::Clean;
            }
            return Body::TooLarge;
        }
        // One byte past the cap catches a file that grew since the stat.
        if f.take(MAX_SCAN_BYTES + 1).read_to_end(&mut buf).is_err() {
            return Body::Clean;
        }
        if buf.contains(&0) {
            return Body::Clean;
        }
        if buf.len() as u64 > MAX_SCAN_BYTES {
            return Body::TooLarge;
        }
        match self.value_rule(&String::from_utf8_lossy(&buf)) {
            Some(rule) => Body::Match(rule),
            None => Body::Clean,
        }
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
    fn copy_from_file_contents() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir_all(dir.path().join("deploy")).expect("mkdir");
        std::fs::write(dir.path().join("deploy/notes.txt"), "nothing to see").expect("write");
        let c = charter(Withhold {
            patterns: vec!["ACME-[0-9]{6}".into()],
            ..Withhold::default()
        });
        scan(&c).check_create(&c, Some(dir.path())).expect("clean");

        // Binary files (holding a NUL) are skipped.
        let mut bin = pem().into_bytes();
        bin.push(0);
        std::fs::write(dir.path().join("blob.bin"), bin).expect("write");
        scan(&c)
            .check_create(&c, Some(dir.path()))
            .expect("binary skipped");

        std::fs::write(dir.path().join("deploy/key.txt"), pem()).expect("write");
        let err = scan(&c)
            .check_create(&c, Some(dir.path()))
            .expect_err("key");
        let msg = err.to_string();
        assert!(
            msg.contains(r#"copy_from file "deploy/key.txt" matches detector "private-key""#),
            "{msg}"
        );
        assert!(!msg.contains("AAAA"), "{msg}");
        assert_eq!(err.client_status(), Some(403));

        std::fs::remove_file(dir.path().join("deploy/key.txt")).expect("rm");
        std::fs::write(dir.path().join("deploy/id.cfg"), "id=ACME-123456").expect("write");
        let msg = scan(&c)
            .check_create(&c, Some(dir.path()))
            .expect_err("pattern")
            .to_string();
        assert!(msg.contains("withhold.patterns[0]"), "{msg}");
        assert!(!msg.contains("123456"), "{msg}");
    }

    #[test]
    fn copy_from_oversized_text_is_refused() {
        let dir = tempfile::tempdir().expect("tempdir");
        let big = dir.path().join("big.log");
        let f = std::fs::File::create(&big).expect("create");
        f.set_len(MAX_SCAN_BYTES + 1).expect("len");
        // A sparse file reads as NULs, so give it a text head.
        std::fs::OpenOptions::new()
            .write(true)
            .open(&big)
            .and_then(|mut f| std::io::Write::write_all(&mut f, &[b'a'; 16 << 10]))
            .expect("head");
        let c = charter(Withhold::default());
        let msg = scan(&c)
            .check_create(&c, Some(dir.path()))
            .expect_err("too large")
            .to_string();
        assert!(
            msg.contains(r#"copy_from file "big.log" is over the 16 MiB"#),
            "{msg}"
        );

        // With no value rules, contents are not read at all.
        let c = charter(Withhold {
            detectors: Some(Vec::new()),
            ..Withhold::default()
        });
        scan(&c)
            .check_create(&c, Some(dir.path()))
            .expect("no value rules");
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
