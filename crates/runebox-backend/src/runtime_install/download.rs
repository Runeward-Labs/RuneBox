//! Downloading release files and verifying them against checksums.

use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256, Sha512};
use tokio::io::AsyncWriteExt;

use crate::error::{BackendError, Result};

use super::{Verify, short_hex};

/// Downloads `url` to `dst` and verifies it, failing closed: a mismatch or
/// a missing sidecar removes the file and errors.
pub(super) async fn download_verified(
    client: &reqwest::Client,
    url: &str,
    dst: &Path,
    verify: &Verify,
    log: &mut Vec<String>,
) -> Result<()> {
    http_get_to_file(client, url, dst)
        .await
        .map_err(|e| BackendError::msg(format!("download {url}: {e}")))?;
    verify_downloaded(client, url, dst, verify, log).await
}

pub(super) async fn verify_downloaded(
    client: &reqwest::Client,
    _url: &str,
    dst: &Path,
    verify: &Verify,
    log: &mut Vec<String>,
) -> Result<()> {
    let result: std::result::Result<String, String> = async {
        match verify {
            Verify::Sha256(want) => verify_digest::<Sha256>(dst, want)
                .map(|()| format!("sha256 {}", short_hex(want))),
            Verify::Sha512Sidecar(sidecar) => {
                let mut side = dst.as_os_str().to_owned();
                side.push(".sha512");
                let side = PathBuf::from(side);
                http_get_to_file(client, sidecar, &side).await.map_err(|e| {
                    format!(
                        "download checksum {sidecar}: {e} (refusing to install an unverified binary)"
                    )
                })?;
                let data = std::fs::read_to_string(&side).map_err(|e| e.to_string())?;
                let want = parse_checksum_sidecar(&data)?;
                verify_digest::<Sha512>(dst, &want)
                    .map(|()| format!("sha512 {}", short_hex(&want)))
            }
        }
    }
    .await;
    match result {
        Ok(how) => {
            let name = dst
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            log.push(format!("verified {name} ({how})"));
            Ok(())
        }
        Err(e) => {
            let _ = std::fs::remove_file(dst);
            Err(BackendError::msg(e))
        }
    }
}

/// Downloads `url` when it exists. A 404 returns `false`; every other
/// non-success status or transport error is an error.
pub(super) async fn try_http_get_to_file(
    client: &reqwest::Client,
    url: &str,
    dst: &Path,
) -> Result<bool> {
    let mut resp = client
        .get(url)
        .send()
        .await
        .map_err(|e| BackendError::msg(format!("download {url}: {e}")))?;
    if resp.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(false);
    }
    if resp.status() != reqwest::StatusCode::OK {
        return Err(BackendError::msg(format!(
            "download {url}: unexpected status {}",
            resp.status()
        )));
    }
    let mut f = tokio::fs::File::create(dst)
        .await
        .map_err(|e| BackendError::io("create download file", e))?;
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| BackendError::msg(format!("download {url}: {e}")))?
    {
        f.write_all(&chunk)
            .await
            .map_err(|e| BackendError::io("write download file", e))?;
    }
    f.flush()
        .await
        .map_err(|e| BackendError::io("flush download file", e))?;
    Ok(true)
}

async fn http_get_to_file(
    client: &reqwest::Client,
    url: &str,
    dst: &Path,
) -> std::result::Result<(), String> {
    let mut resp = client.get(url).send().await.map_err(|e| e.to_string())?;
    if resp.status() != reqwest::StatusCode::OK {
        return Err(format!("unexpected status {}", resp.status()));
    }
    let mut f = tokio::fs::File::create(dst)
        .await
        .map_err(|e| e.to_string())?;
    while let Some(chunk) = resp.chunk().await.map_err(|e| e.to_string())? {
        f.write_all(&chunk).await.map_err(|e| e.to_string())?;
    }
    f.flush().await.map_err(|e| e.to_string())
}

/// Extracts the digest from a `sha512sum`-style sidecar (`<hex>  <file>`).
pub fn parse_checksum_sidecar(data: &str) -> std::result::Result<String, String> {
    data.split_whitespace()
        .next()
        .filter(|h| !h.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| "empty or malformed checksum sidecar".to_owned())
}

/// Hashes `path` with `D` and compares (case-insensitively) with `want`.
pub(super) fn verify_digest<D: Digest>(path: &Path, want: &str) -> std::result::Result<(), String> {
    let data = std::fs::read(path).map_err(|e| e.to_string())?;
    let got = hex::encode(D::digest(&data));
    if got.eq_ignore_ascii_case(want.trim()) {
        Ok(())
    } else {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        Err(format!(
            "checksum mismatch for {name}: got {got}, want {} (failing closed)",
            want.trim()
        ))
    }
}
