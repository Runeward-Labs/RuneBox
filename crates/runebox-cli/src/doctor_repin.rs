//! Re-pinning the sandbox image: `fix --check image.pull` rewrites a
//! Charter's tag-only `image` to the digest the engine resolved. Only the
//! value on the image line changes; the rest of the file stays byte for
//! byte the same.

use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Result, anyhow, bail};
use runebox_charter::SignedCharters;

/// The file a Charter was loaded from, and whether it is signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CharterFile {
    /// The Charter's path.
    pub path: PathBuf,
    /// A detached signature sits next to it, or loads require one. A signed
    /// Charter is never edited: the signature would no longer verify.
    pub signed: bool,
}

impl CharterFile {
    /// Describes `path`, reading the signature requirement from the
    /// environment.
    pub fn new(path: &Path) -> Self {
        let required = SignedCharters::from_lookup(|k| std::env::var(k).ok());
        Self {
            path: path.to_owned(),
            signed: required != SignedCharters::Disabled || sig_path(path).exists(),
        }
    }
}

fn sig_path(path: &Path) -> PathBuf {
    let mut sig = path.as_os_str().to_owned();
    sig.push(".sig");
    PathBuf::from(sig)
}

/// The repository part of a reference, without tag or digest, normalized
/// so `ubuntu` and `docker.io/library/ubuntu` compare equal.
fn repository(image: &str) -> &str {
    let name = image.split_once('@').map_or(image, |(n, _)| n);
    let name = match name.rfind(':') {
        Some(i) if !name[i..].contains('/') => &name[..i],
        _ => name,
    };
    let name = name
        .strip_prefix("docker.io/")
        .or_else(|| name.strip_prefix("index.docker.io/"))
        .unwrap_or(name);
    name.strip_prefix("library/").unwrap_or(name)
}

/// The registry digest for `image` among the engine's `RepoDigests`.
pub fn resolved_digest<'a>(image: &str, repo_digests: &'a [String]) -> Option<&'a str> {
    let repo = repository(image);
    repo_digests.iter().find_map(|entry| {
        let (name, digest) = entry.split_once('@')?;
        (repository(name) == repo).then_some(digest)
    })
}

/// A planned edit of the image line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepinEdit {
    /// 1-based line number of the image value.
    pub line: usize,
    /// The whole file after the edit.
    pub text: String,
}

/// The byte span of `from` on `line` when the line is an `image` key with
/// exactly that value (TOML `image = "..."`, YAML `image: ...`, JSON
/// `"image": "..."`).
fn image_value_span(line: &str, from: &str) -> Option<(usize, usize)> {
    let body = line.trim_start();
    let rest = ["\"image\"", "'image'", "image"]
        .iter()
        .find_map(|key| body.strip_prefix(key))?;
    let rest = rest.trim_start();
    let value = rest
        .strip_prefix('=')
        .or_else(|| rest.strip_prefix(':'))?
        .trim_start();
    let start = line.len() - value.len();
    for quote in ["\"", "'", ""] {
        let Some(tail) = value
            .strip_prefix(quote)
            .and_then(|v| v.strip_prefix(from))
            .and_then(|v| v.strip_prefix(quote))
        else {
            continue;
        };
        let ends = tail.is_empty() || tail.starts_with([' ', '\t', '\r', '\n', ',', '#', '}']);
        if quote.is_empty() && !ends {
            continue;
        }
        let at = start + quote.len();
        return Some((at, at + from.len()));
    }
    None
}

/// Plans replacing the image `from` with `to` in a Charter's text. Exactly
/// one image line must hold `from`, and the edited file must parse to the
/// same Charter apart from the image.
pub fn plan_repin(text: &str, is_toml: bool, from: &str, to: &str) -> Result<RepinEdit, String> {
    let mut found = None;
    let mut offset = 0;
    for (n, line) in text.split_inclusive('\n').enumerate() {
        if let Some((start, end)) = image_value_span(line, from) {
            if found.is_some() {
                return Err(format!("{from} appears on more than one image line"));
            }
            found = Some((n + 1, offset + start, offset + end));
        }
        offset += line.len();
    }
    let Some((line, start, end)) = found else {
        return Err(format!("no image line holds {from}"));
    };
    let edited = format!("{}{to}{}", &text[..start], &text[end..]);
    let before = runebox_charter::parse_bytes(text.as_bytes(), is_toml)?;
    let mut after = runebox_charter::parse_bytes(edited.as_bytes(), is_toml)
        .map_err(|e| format!("the edited Charter does not parse: {e}"))?;
    if after.host.image != to {
        return Err("the edit did not change the image".into());
    }
    after.host.image = before.host.image.clone();
    if after != before {
        return Err("the edit would change more than the image".into());
    }
    Ok(RepinEdit { line, text: edited })
}

/// Plans the edit for the Charter file on disk.
pub fn plan_file(path: &Path, from: &str, to: &str) -> Result<RepinEdit, String> {
    let text =
        std::fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let is_toml = path.extension().is_some_and(|e| e == "toml");
    plan_repin(&text, is_toml, from, to)
}

/// Rewrites the image line in place, keeping the file's mode. Plans again
/// first, so a file changed since doctor ran is not overwritten blindly.
pub fn apply_repin(path: &Path, from: &str, to: &str) -> Result<()> {
    if CharterFile::new(path).signed {
        bail!(
            "{} is signed; pin the image by hand and sign it again",
            path.display()
        );
    }
    let edit = plan_file(path, from, to).map_err(|e| anyhow!(e))?;
    let dir = path.parent().filter(|d| !d.as_os_str().is_empty());
    let mut tmp = tempfile::Builder::new()
        .prefix(".repin-")
        .tempfile_in(dir.unwrap_or(Path::new(".")))?;
    tmp.write_all(edit.text.as_bytes())?;
    let perms = std::fs::metadata(path)?.permissions();
    std::fs::set_permissions(tmp.path(), perms)?;
    tmp.persist(path)
        .map_err(|e| anyhow!("replace {}: {}", path.display(), e.error))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const FROM: &str = "ghcr.io/a/b:1";
    const TO: &str = "ghcr.io/a/b:1@sha256:abc";

    #[test]
    fn digest_matches_the_repository() {
        let digests = vec![
            "ghcr.io/other/x@sha256:111".to_owned(),
            "ghcr.io/a/b@sha256:abc".to_owned(),
        ];
        assert_eq!(resolved_digest(FROM, &digests), Some("sha256:abc"));
        assert_eq!(resolved_digest("ghcr.io/a/c:1", &digests), None);
        let hub = vec!["docker.io/library/busybox@sha256:bb".to_owned()];
        assert_eq!(resolved_digest("busybox:1.36", &hub), Some("sha256:bb"));
        let port = vec!["localhost:5000/x@sha256:p".to_owned()];
        assert_eq!(resolved_digest("localhost:5000/x", &port), Some("sha256:p"));
    }

    #[test]
    fn toml_edit_touches_only_the_image() {
        let text = format!(
            "# keep me\npolicy_default = \"deny\"\n\n[host]\ntype = \"container\"\nimage   = \"{FROM}\"  # pinned later\n"
        );
        let edit = plan_repin(&text, true, FROM, TO).unwrap();
        assert_eq!(edit.line, 6);
        assert_eq!(edit.text, text.replace(FROM, TO));
    }

    #[test]
    fn yaml_and_json_edits() {
        let yaml = format!("host:\n  type: container\n  image: {FROM}\n");
        let edit = plan_repin(&yaml, false, FROM, TO).unwrap();
        assert_eq!(edit.text, yaml.replace(FROM, TO));

        let quoted = format!("host:\n  image: '{FROM}'\n");
        let edit = plan_repin(&quoted, false, FROM, TO).unwrap();
        assert_eq!(edit.text, quoted.replace(FROM, TO));

        let json = format!("{{\n  \"host\": {{\n    \"image\": \"{FROM}\"\n  }}\n}}\n");
        let edit = plan_repin(&json, false, FROM, TO).unwrap();
        assert_eq!(edit.line, 3);
        assert_eq!(edit.text, json.replace(FROM, TO));
    }

    #[test]
    fn ambiguous_or_missing_lines_are_refused() {
        let none = "[host]\ntype = \"container\"\n";
        assert!(plan_repin(none, true, FROM, TO).is_err());
        let prefix = format!("[host]\nimage = \"{FROM}-extra\"\n");
        assert!(plan_repin(&prefix, true, FROM, TO).is_err());
        let twice = format!("host:\n  image: {FROM}\n# image: {FROM}\n");
        // The commented line is not an image key, so only one match.
        assert!(plan_repin(&twice, false, FROM, TO).is_ok());
    }

    #[test]
    fn apply_rewrites_and_keeps_mode() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("c.toml");
        let text = format!("[host]\nimage = \"{FROM}\"\n");
        std::fs::write(&path, &text).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        }
        apply_repin(&path, FROM, TO).unwrap();
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            text.replace(FROM, TO)
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o640);
        }
        // Already pinned: nothing left to edit.
        assert!(apply_repin(&path, FROM, TO).is_err());
    }

    #[test]
    fn signed_charter_is_never_edited() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("c.toml");
        let text = format!("[host]\nimage = \"{FROM}\"\n");
        std::fs::write(&path, &text).unwrap();
        std::fs::write(tmp.path().join("c.toml.sig"), "sig").unwrap();
        assert!(CharterFile::new(&path).signed);
        assert!(apply_repin(&path, FROM, TO).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
    }
}
