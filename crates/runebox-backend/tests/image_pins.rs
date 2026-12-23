//! Every default image Rune Box ships is pinned by digest (`name:tag@sha256:…`):
//! the built-in sandbox images, the base images of `deploy/Dockerfile*`, and
//! the images the Helm chart names.
//!
//! Rune Box's own release images (the server, the egress sidecar and the
//! CSI driver) are built by the same release as the binary and the chart.
//! The release workflow pins them in the published chart and lists every
//! image's digest in the signed `images.json`
//! (`scripts/pin-release-images.py`). It pushes the egress image before
//! building the CLI binaries and passes its digest to them, so a released
//! binary's built-in [`DEFAULT_EGRESS_IMAGE`] is pinned too. Source builds and
//! the server image, built alongside the egress image, carry this version's
//! tag alone; the chart pins the server's egress image with
//! `RUNEBOX_EGRESS_IMAGE`.
//!
//! Every Rune Box image a shipped file names must also live under
//! [`REGISTRY`], where the release workflow publishes.

#![allow(clippy::expect_used, reason = "tests")]

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use runebox_backend::config::{DEFAULT_EGRESS_IMAGE, DEFAULT_IMAGE};

/// Where the release workflow publishes images.
const REGISTRY: &str = "ghcr.io/runeward-labs/";

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// `name:tag@sha256:<64 lowercase hex>`.
fn pinned(image: &str) -> bool {
    let Some((name, digest)) = image.rsplit_once("@sha256:") else {
        return false;
    };
    let tagged = name
        .rsplit('/')
        .next()
        .is_some_and(|last| last.contains(':'));
    tagged
        && digest.len() == 64
        && digest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[test]
fn pin_check() {
    assert!(pinned(
        "alpine:3.24@sha256:294b683cb724975bec92580e1e685676bd4b50bda910ddb8c51d4cabeaec77e6"
    ));
    assert!(!pinned("alpine:3.24"));
    assert!(!pinned(
        "alpine@sha256:294b683cb724975bec92580e1e685676bd4b50bda910ddb8c51d4cabeaec77e6"
    ));
    assert!(!pinned("alpine:3.24@sha256:abc"));
}

#[test]
fn built_in_images_are_pinned() {
    for image in [DEFAULT_IMAGE, runebox_charter::DEFAULT_SANDBOX_IMAGE] {
        assert!(pinned(image), "{image} is not pinned by digest");
    }
    let tagged = format!("{REGISTRY}runebox-egress:v{}", env!("CARGO_PKG_VERSION"));
    let want = match option_env!("RUNEBOX_EGRESS_DIGEST") {
        Some(digest) if !digest.is_empty() => format!("{tagged}@{digest}"),
        _ => tagged,
    };
    assert_eq!(
        DEFAULT_EGRESS_IMAGE, want,
        "the egress image follows this release"
    );
}

/// A release builds the binaries after the egress image is pushed, passes its
/// digest, and makes `build.rs` refuse to build without it.
#[test]
fn release_pins_the_built_in_egress_image() {
    let workflow =
        std::fs::read_to_string(repo_root().join(".github/workflows/release.yml")).expect("read");
    for line in [
        "needs: [verify, images-merge]",
        "name: image-digest-runebox-egress",
        "want=\"ghcr.io/runeward-labs/runebox-egress:${RELEASE_REF}@\"",
        "echo \"RUNEBOX_EGRESS_DIGEST=${ref#*@}\" >> \"$GITHUB_ENV\"",
        "echo \"RUNEBOX_EGRESS_DIGEST_REQUIRED=1\" >> \"$GITHUB_ENV\"",
    ] {
        assert!(workflow.contains(line), "release.yml is missing {line:?}");
    }
}

/// The text files under `dir`, skipping build output and dependencies.
fn text_files(dir: &Path, out: &mut Vec<(PathBuf, String)>) {
    for entry in std::fs::read_dir(dir).expect("read dir") {
        let path = entry.expect("entry").path();
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if path.is_dir() {
            // docs/assets holds recorded demo output.
            let skip = matches!(name, "target" | "node_modules" | "dist-bin" | "testdata")
                || path.ends_with("docs/assets");
            if !skip {
                text_files(&path, out);
            }
        } else if let Ok(text) = std::fs::read_to_string(&path) {
            out.push((path, text));
        }
    }
}

/// `ghcr.io/<owner>/` references in `text` that are not under [`REGISTRY`].
fn foreign_images(text: &str) -> Vec<String> {
    let lower = text.to_ascii_lowercase();
    lower
        .match_indices("ghcr.io/")
        .map(|(at, _)| {
            // The original text: image references are lower case.
            text[at..]
                .split(|c: char| c.is_whitespace() || "\"'`<>()|\\".contains(c))
                .next()
                .unwrap_or_default()
                .to_owned()
        })
        // `ghcr.io/acme/` is the documentation's placeholder owner.
        .filter(|image| !image.starts_with(REGISTRY) && !image.starts_with("ghcr.io/acme/"))
        .collect()
}

#[test]
fn foreign_image_check() {
    assert!(foreign_images("image = \"ghcr.io/runeward-labs/runebox:v1\"").is_empty());
    assert_eq!(
        foreign_images("pull `ghcr.io/other/runebox:v1`"),
        ["ghcr.io/other/runebox:v1"]
    );
    assert_eq!(
        foreign_images("oci://ghcr.io/Runeward-Labs/runebox"),
        ["ghcr.io/Runeward-Labs/runebox"]
    );
    assert_eq!(
        foreign_images("ghcr.io/runeward-labs-old/runebox"),
        ["ghcr.io/runeward-labs-old/runebox"]
    );
}

#[test]
fn shipped_files_name_only_published_images() {
    let root = repo_root();
    let mut files = Vec::new();
    for dir in [
        ".github", "adapters", "deploy", "dist", "docs", "examples", "scripts", "web",
    ] {
        text_files(&root.join(dir), &mut files);
    }
    for file in ["README.md", "SECURITY.md", "install.sh"] {
        let path = root.join(file);
        let text = std::fs::read_to_string(&path).expect("read");
        files.push((path, text));
    }
    // Crate sources up to their unit tests, whose images are made up.
    let mut sources = Vec::new();
    for entry in std::fs::read_dir(root.join("crates")).expect("read crates/") {
        let src = entry.expect("entry").path().join("src");
        if src.is_dir() {
            text_files(&src, &mut sources);
        }
    }
    for (path, text) in sources {
        let is_test = path.components().any(|c| c.as_os_str() == "tests")
            || path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.ends_with("tests.rs"));
        if !is_test {
            let code = text.split("#[cfg(test)]").next().unwrap_or_default();
            files.push((path, code.to_owned()));
        }
    }

    let mut wrong = Vec::new();
    let mut named = 0;
    for (path, text) in &files {
        named += text.matches(REGISTRY).count();
        for image in foreign_images(text) {
            wrong.push(format!("{}: {image}", path.display()));
        }
    }
    assert!(named > 0, "no Rune Box images found");
    assert!(
        wrong.is_empty(),
        "images outside {REGISTRY}:\n{}",
        wrong.join("\n")
    );
    for image in [DEFAULT_EGRESS_IMAGE, runebox_charter::DEFAULT_SANDBOX_IMAGE] {
        assert!(image.starts_with(REGISTRY), "{image}");
    }
}

#[test]
fn dockerfile_base_images_are_pinned() {
    let dir = repo_root().join("deploy");
    let mut checked = 0;
    for entry in std::fs::read_dir(&dir).expect("read deploy/") {
        let path = entry.expect("entry").path();
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if !name.starts_with("Dockerfile") {
            continue;
        }
        let text = std::fs::read_to_string(&path).expect("read Dockerfile");
        let mut stages = HashSet::new();
        for line in text.lines() {
            let mut words = line.split_whitespace();
            if !words.next().is_some_and(|w| w.eq_ignore_ascii_case("FROM")) {
                continue;
            }
            let words: Vec<_> = words.filter(|w| !w.starts_with("--")).collect();
            let Some(image) = words.first() else {
                continue;
            };
            if !stages.contains(*image) {
                assert!(
                    pinned(image),
                    "{name}: FROM {image} is not pinned by digest"
                );
                checked += 1;
            }
            if let [_, as_kw, stage] = words.as_slice()
                && as_kw.eq_ignore_ascii_case("AS")
            {
                stages.insert((*stage).to_owned());
            }
        }
    }
    assert!(checked > 0, "no Dockerfile base images found");
}

/// Image references written into the chart: any `image:`-like value that
/// names a registry image rather than a template expression.
#[test]
fn helm_chart_images_are_pinned() {
    let chart = repo_root().join("deploy/helm/runebox");
    let mut files = vec![chart.join("values.yaml")];
    for entry in std::fs::read_dir(chart.join("templates")).expect("read templates") {
        files.push(entry.expect("entry").path());
    }
    let mut checked = 0;
    for path in files {
        let text = std::fs::read_to_string(&path).expect("read chart file");
        for line in text.lines() {
            let line = line.split(" #").next().unwrap_or_default().trim();
            if line.starts_with('#') {
                continue;
            }
            let Some((key, value)) = line.split_once(':') else {
                continue;
            };
            let key = key.trim().trim_start_matches("- ");
            let value = value.trim().trim_matches('"');
            let is_image_key =
                key == "image" || matches!(key, "provisioner" | "registrar" | "livenessProbe");
            if !is_image_key || value.is_empty() || value.starts_with("{{") {
                continue;
            }
            // A plain `image:` mapping key (with nested fields) has no value.
            assert!(
                pinned(value),
                "{}: {key}: {value} is not pinned by digest",
                path.display()
            );
            checked += 1;
        }
    }
    assert!(checked > 0, "no chart images found");
}

/// The lines of the chart's values that the release workflow rewrites to
/// pin Rune Box's own images (`scripts/pin-release-images.py`).
#[test]
fn chart_has_the_release_pin_slots() {
    let values = std::fs::read_to_string(repo_root().join("deploy/helm/runebox/values.yaml"))
        .expect("read values.yaml");
    let script = std::fs::read_to_string(repo_root().join("scripts/pin-release-images.py"))
        .expect("read pin script");
    for slot in [
        "  digest: \"\"",
        "  image: \"\"  # egress",
        "    image: \"\"  # csi-directvolume",
    ] {
        let lines = values.lines().filter(|l| *l == slot).count();
        assert_eq!(lines, 1, "values.yaml must have exactly one line {slot:?}");
        assert!(
            script.contains(&format!("'{slot}'")),
            "pin script does not rewrite {slot:?}"
        );
    }
}
