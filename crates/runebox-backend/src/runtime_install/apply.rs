//! Applying a plan: privileged writes, `kubectl apply` and file helpers.

use std::path::Path;
use std::process::Stdio;

use tokio::io::AsyncWriteExt;
use tokio::process::Command;

use crate::error::{BackendError, Result};

use super::download::download_verified;
use super::gvisor::stage_gvisor_release;
use super::{APPLY_TIMEOUT, CheckStatus, DOWNLOAD_TIMEOUT, Plan, Step, next_steps};

/// Performs a plan and returns what was done, line by line. Privileged
/// writes happen only when the plan was made as root; otherwise binaries
/// are staged and verified, and the exact `sudo` commands are returned.
/// A plan with a failing check is refused.
pub async fn apply(plan: &Plan) -> Result<Vec<String>> {
    if plan.blocked() {
        let failed: Vec<String> = plan
            .checks
            .iter()
            .filter(|c| c.status == CheckStatus::Fail)
            .map(|c| format!("{}: {}", c.name, c.detail))
            .collect();
        return Err(BackendError::msg(format!(
            "refusing to apply: {}",
            failed.join("; ")
        )));
    }
    let mut log = Vec::new();
    let needs_staging = plan
        .steps
        .iter()
        .any(|s| matches!(s, Step::Download { .. } | Step::DownloadGvisor { .. }));
    let staging = if needs_staging {
        Some(
            tempfile::Builder::new()
                .prefix("runebox-runtime-")
                .tempdir()
                .map_err(|e| BackendError::io("create staging dir", e))?,
        )
    } else {
        None
    };
    runebox_keys::tls::install_default();
    let client = reqwest::Client::builder()
        .timeout(DOWNLOAD_TIMEOUT)
        .build()
        .map_err(|e| BackendError::msg(format!("http client: {e}")))?;
    for step in &plan.steps {
        match step {
            Step::DownloadGvisor { base, runsc_sha256 } => {
                let dir = staging
                    .as_ref()
                    .map(tempfile::TempDir::path)
                    .ok_or_else(|| {
                        BackendError::msg("no staging directory for gVisor download".to_owned())
                    })?;
                log.extend(stage_gvisor_release(base, dir, runsc_sha256).await?);
            }
            Step::Download { url, name, verify } => {
                let dir = staging
                    .as_ref()
                    .map(tempfile::TempDir::path)
                    .ok_or_else(|| {
                        BackendError::msg("no staging directory for download".to_owned())
                    })?;
                let dst = dir.join(name);
                download_verified(&client, url, &dst, verify, &mut log).await?;
            }
            Step::Install { name, dest } => {
                let dir = staging
                    .as_ref()
                    .map(tempfile::TempDir::path)
                    .ok_or_else(|| {
                        BackendError::msg("no staging directory for install".to_owned())
                    })?;
                let src = dir.join(name);
                set_executable(&src)?;
                if plan.root {
                    install_file(&src, dest)?;
                    log.push(format!("installed {}", dest.display()));
                } else {
                    log.push(format!(
                        "sudo install -m 0755 {} {}",
                        src.display(),
                        dest.display()
                    ));
                }
            }
            Step::InstallDirectory { name, dest } => {
                let dir = staging
                    .as_ref()
                    .map(tempfile::TempDir::path)
                    .ok_or_else(|| {
                        BackendError::msg("no staging directory for directory install".to_owned())
                    })?;
                let src = dir.join(name);
                if !src.is_dir() {
                    continue;
                }
                if plan.root {
                    copy_tree(&src, dest)?;
                    log.push(format!("installed {}/", dest.display()));
                } else {
                    log.push(format!("sudo install -d {}", dest.display()));
                    log.push(format!(
                        "sudo cp -R {}/. {}/",
                        src.display(),
                        dest.display()
                    ));
                }
            }
            Step::Link { target, link } => {
                if plan.root {
                    link_file(target, link)?;
                    log.push(format!("linked {} -> {}", link.display(), target.display()));
                } else {
                    log.push(format!(
                        "sudo ln -sf {} {}",
                        target.display(),
                        link.display()
                    ));
                }
            }
            Step::WriteDaemonJson { path, content } => {
                if plan.root {
                    if let Some(parent) = path.parent() {
                        std::fs::create_dir_all(parent)
                            .map_err(|e| BackendError::io("create daemon.json dir", e))?;
                    }
                    std::fs::write(path, format!("{content}\n"))
                        .map_err(|e| BackendError::io("write daemon.json", e))?;
                    log.push(format!("wrote {}", path.display()));
                    log.push("restart the engine: systemctl restart docker".to_owned());
                } else {
                    log.push(format!(
                        "# not root: write the merged {} yourself:",
                        path.display()
                    ));
                    log.push(format!(
                        "sudo tee {} >/dev/null <<'EOF'\n{content}\nEOF",
                        path.display()
                    ));
                    log.push("sudo systemctl restart docker".to_owned());
                }
            }
            Step::ApplyRuntimeClass { manifest } => {
                log.extend(apply_manifest(manifest).await?);
            }
            Step::Manual { text } => log.push(format!("manual: {text}")),
        }
    }
    if let Some(dir) = staging
        && !plan.root
    {
        // Keep the verified binaries for the printed sudo commands.
        let kept = dir.keep();
        log.push(format!(
            "(remove the staging dir when done: rm -rf {})",
            kept.display()
        ));
    }
    log.push(next_steps(&plan.runtime_class));
    Ok(log)
}

async fn apply_manifest(manifest: &str) -> Result<Vec<String>> {
    let Some(kubectl) = crate::factory::look_path("kubectl") else {
        return Ok(vec![format!(
            "kubectl not found in PATH; apply the manifest by hand:\nkubectl apply -f - <<'EOF'\n{manifest}EOF"
        )]);
    };
    let mut child = Command::new(kubectl)
        .args(["apply", "-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| BackendError::msg(format!("kubectl apply: {e}")))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(manifest.as_bytes())
            .await
            .map_err(|e| BackendError::io("kubectl stdin", e))?;
    }
    let out = tokio::time::timeout(APPLY_TIMEOUT, child.wait_with_output())
        .await
        .map_err(|_| BackendError::Timeout("kubectl apply timed out".into()))?
        .map_err(|e| BackendError::msg(format!("kubectl apply: {e}")))?;
    if !out.status.success() {
        let detail = String::from_utf8_lossy(&out.stderr);
        return Err(BackendError::msg(format!(
            "kubectl apply failed: {}",
            detail.lines().next().unwrap_or("").trim()
        )));
    }
    Ok(vec![String::from_utf8_lossy(&out.stdout).trim().to_owned()])
}

#[cfg(unix)]
fn set_executable(p: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755))
        .map_err(|e| BackendError::io("chmod staged binary", e))
}

#[cfg(not(unix))]
fn set_executable(_: &Path) -> Result<()> {
    Ok(())
}

#[cfg(unix)]
fn link_file(target: &Path, link: &Path) -> Result<()> {
    if let Some(parent) = link.parent() {
        std::fs::create_dir_all(parent).map_err(|e| BackendError::io("create bin dir", e))?;
    }
    if link.symlink_metadata().is_ok() {
        std::fs::remove_file(link).map_err(|e| BackendError::io("replace link", e))?;
    }
    std::os::unix::fs::symlink(target, link).map_err(|e| BackendError::io("create link", e))
}

#[cfg(not(unix))]
fn link_file(_: &Path, _: &Path) -> Result<()> {
    Err(BackendError::Unsupported(
        "symlinks need a Unix host".into(),
    ))
}

/// Moves `src` to `dst`, copying when they are on different filesystems.
fn install_file(src: &Path, dst: &Path) -> Result<()> {
    if let Some(parent) = dst.parent() {
        std::fs::create_dir_all(parent).map_err(|e| BackendError::io("create bin dir", e))?;
    }
    if std::fs::rename(src, dst).is_ok() {
        return Ok(());
    }
    std::fs::copy(src, dst).map_err(|e| BackendError::io("install binary", e))?;
    set_executable(dst)?;
    std::fs::remove_file(src).map_err(|e| BackendError::io("remove staged binary", e))
}

fn copy_tree(src: &Path, dst: &Path) -> Result<()> {
    std::fs::create_dir_all(dst).map_err(|e| BackendError::io("create install directory", e))?;
    for item in std::fs::read_dir(src).map_err(|e| BackendError::io("read staged directory", e))? {
        let item = item.map_err(|e| BackendError::io("read staged directory entry", e))?;
        let from = item.path();
        let to = dst.join(item.file_name());
        let kind = item
            .file_type()
            .map_err(|e| BackendError::io("read staged entry type", e))?;
        if kind.is_dir() {
            copy_tree(&from, &to)?;
        } else if kind.is_file() {
            std::fs::copy(&from, &to)
                .map_err(|e| BackendError::io("install gVisor support file", e))?;
            let permissions = std::fs::metadata(&from)
                .map_err(|e| BackendError::io("read gVisor support file metadata", e))?
                .permissions();
            std::fs::set_permissions(&to, permissions)
                .map_err(|e| BackendError::io("set gVisor support file permissions", e))?;
        } else {
            return Err(BackendError::msg(format!(
                "refusing special staged entry {}",
                from.display()
            )));
        }
    }
    Ok(())
}
