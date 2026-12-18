//! gVisor: the arch mapping, the Docker/Podman plan, and staging a verified
//! release from the official bucket.

use std::fs::File;
use std::path::{Path, PathBuf};

use sha2::Sha256;

use crate::error::{BackendError, Result};

use super::download::{download_verified, try_http_get_to_file, verify_digest, verify_downloaded};
use super::planner::{check, daemon_step};
use super::{
    CheckStatus, DOWNLOAD_TIMEOUT, Engine, GVISOR_RELEASE_BASE, HostFacts, Plan, Request, Step,
    Verify, non_empty, short_hex,
};

/// Maps a Rust target arch to the gVisor bucket's arch directory.
pub fn gvisor_arch(arch: &str) -> std::result::Result<&'static str, String> {
    match arch {
        "x86_64" | "amd64" => Ok("x86_64"),
        "aarch64" | "arm64" => Ok("aarch64"),
        other => Err(format!(
            "unsupported architecture {other:?}: gVisor publishes amd64 (x86_64) and arm64 builds"
        )),
    }
}

pub(super) fn plan_gvisor(req: &Request, facts: &HostFacts, p: &mut Plan) {
    let arch = match gvisor_arch(&facts.arch) {
        Ok(a) => a,
        Err(e) => {
            check(&mut p.checks, "arch", CheckStatus::Fail, e);
            return;
        }
    };
    let base = format!(
        "{}/{}/{arch}",
        non_empty(req.release_base.trim_end_matches('/'), GVISOR_RELEASE_BASE),
        req.version()
    );
    let bin = req.bin_dir();
    p.steps.push(Step::DownloadGvisor {
        base,
        runsc_sha256: req.sha256.trim().to_ascii_lowercase(),
    });
    for name in ["runsc", "containerd-shim-runsc-v1"] {
        p.steps.push(Step::Install {
            name: name.to_owned(),
            dest: bin.join(name),
        });
    }
    p.steps.push(Step::InstallDirectory {
        name: "gvisor-bin".into(),
        dest: bin.join("gvisor-bin"),
    });
    match req.engine {
        Engine::Docker => {
            let entry = serde_json::json!({ "path": bin.join("runsc").to_string_lossy() });
            daemon_step(req, facts, p, "runsc", entry);
        }
        _ => p.steps.push(Step::Manual {
            text: format!(
                "Podman finds runsc in {} through containers.conf [engine.runtimes]; run with --runtime runsc.",
                bin.display()
            ),
        }),
    }
}

/// Downloads and verifies one gVisor release into `staging`.
///
/// Current release directories contain `gvisor.tar.bz2`; older dated
/// releases contain `runsc` and `containerd-shim-runsc-v1` directly. The
/// archive is preferred and a 404 alone selects the legacy layout. Any
/// other download, checksum, or extraction error fails closed.
pub async fn stage_gvisor_release(
    base: &str,
    staging: &Path,
    runsc_sha256: &str,
) -> Result<Vec<String>> {
    std::fs::create_dir_all(staging)
        .map_err(|e| BackendError::io("create gVisor staging dir", e))?;
    runebox_keys::tls::install_default();
    let client = reqwest::Client::builder()
        .timeout(DOWNLOAD_TIMEOUT)
        .build()
        .map_err(|e| BackendError::msg(format!("http client: {e}")))?;
    let archive_url = format!("{base}/gvisor.tar.bz2");
    let archive = staging.join("gvisor.tar.bz2");
    let mut log = Vec::new();
    if try_http_get_to_file(&client, &archive_url, &archive).await? {
        verify_downloaded(
            &client,
            &archive_url,
            &archive,
            &Verify::Sha512Sidecar(format!("{archive_url}.sha512")),
            &mut log,
        )
        .await?;
        extract_gvisor_archive(&archive, staging)?;
        if !runsc_sha256.is_empty() {
            verify_digest::<Sha256>(&staging.join("runsc"), runsc_sha256)
                .map_err(BackendError::msg)?;
            log.push(format!(
                "verified runsc (sha256 {})",
                short_hex(runsc_sha256)
            ));
        }
        log.push("staged gVisor archive layout".to_owned());
        return Ok(log);
    }

    log.push("gVisor archive not found; using legacy per-binary layout".to_owned());
    for name in ["runsc", "containerd-shim-runsc-v1"] {
        let url = format!("{base}/{name}");
        let verify = if name == "runsc" && !runsc_sha256.is_empty() {
            Verify::Sha256(runsc_sha256.to_ascii_lowercase())
        } else {
            Verify::Sha512Sidecar(format!("{url}.sha512"))
        };
        download_verified(&client, &url, &staging.join(name), &verify, &mut log).await?;
    }
    Ok(log)
}

/// Extracts the verified gVisor archive into `staging`, accepting only the
/// two runtime binaries and the `gvisor-bin/` directory. Links and unsafe
/// paths are refused rather than followed.
pub fn extract_gvisor_archive(archive: &Path, staging: &Path) -> Result<()> {
    let file = File::open(archive).map_err(|e| BackendError::io("open gVisor archive", e))?;
    let decoder = bzip2::read::BzDecoder::new(file);
    let mut tar = tar::Archive::new(decoder);
    let entries = tar
        .entries()
        .map_err(|e| BackendError::io("read gVisor archive", e))?;
    for entry in entries {
        let mut entry = entry.map_err(|e| BackendError::io("read gVisor archive entry", e))?;
        let path = entry
            .path()
            .map_err(|e| BackendError::io("read gVisor archive path", e))?;
        let path = safe_relative_path(&path)?;
        let wanted = path == Path::new("runsc")
            || path == Path::new("containerd-shim-runsc-v1")
            || path.starts_with("gvisor-bin");
        if !wanted {
            continue;
        }
        let kind = entry.header().entry_type();
        if !(kind.is_file() || kind.is_dir()) {
            return Err(BackendError::msg(format!(
                "refusing link or special entry {} in gVisor archive",
                path.display()
            )));
        }
        let dst = staging.join(&path);
        if kind.is_dir() {
            std::fs::create_dir_all(&dst)
                .map_err(|e| BackendError::io("create gVisor archive directory", e))?;
        } else {
            if let Some(parent) = dst.parent() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| BackendError::io("create gVisor archive directory", e))?;
            }
            entry
                .unpack(&dst)
                .map_err(|e| BackendError::io("extract gVisor archive entry", e))?;
        }
    }
    for name in ["runsc", "containerd-shim-runsc-v1"] {
        if !staging.join(name).is_file() {
            return Err(BackendError::msg(format!(
                "gVisor archive is missing required binary {name}"
            )));
        }
    }
    if !staging.join("gvisor-bin").is_dir() {
        return Err(BackendError::msg(
            "gVisor archive is missing required gvisor-bin directory".to_owned(),
        ));
    }
    Ok(())
}

fn safe_relative_path(path: &Path) -> Result<PathBuf> {
    let mut safe = PathBuf::new();
    for component in path.components() {
        match component {
            std::path::Component::Normal(part) => safe.push(part),
            std::path::Component::CurDir => {}
            _ => {
                return Err(BackendError::msg(format!(
                    "unsafe path {} in gVisor archive",
                    path.display()
                )));
            }
        }
    }
    if safe.as_os_str().is_empty() {
        return Err(BackendError::msg("empty path in gVisor archive".to_owned()));
    }
    Ok(safe)
}
