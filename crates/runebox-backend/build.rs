//! Sets the built-in egress image: the published `runebox-egress` image of
//! this version, pinned by `$RUNEBOX_EGRESS_DIGEST` when set at build time.
//! The release workflow pushes that image first, passes its digest and sets
//! `RUNEBOX_EGRESS_DIGEST_REQUIRED=1` so the build fails without it; source
//! builds use the version tag alone.

fn main() -> Result<(), String> {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=RUNEBOX_EGRESS_DIGEST");
    println!("cargo:rerun-if-env-changed=RUNEBOX_EGRESS_DIGEST_REQUIRED");
    let version = std::env::var("CARGO_PKG_VERSION").map_err(|e| e.to_string())?;
    let mut image = format!("ghcr.io/runeward-labs/runebox-egress:v{version}");
    let digest = std::env::var("RUNEBOX_EGRESS_DIGEST").unwrap_or_default();
    // Release builds set this so a missing digest fails the build instead of
    // shipping a tag-only default.
    let required = std::env::var("RUNEBOX_EGRESS_DIGEST_REQUIRED").is_ok_and(|v| v == "1");
    if required && digest.is_empty() {
        return Err("RUNEBOX_EGRESS_DIGEST_REQUIRED=1 but RUNEBOX_EGRESS_DIGEST is unset".into());
    }
    if !digest.is_empty() {
        let valid = digest.strip_prefix("sha256:").is_some_and(|hex| {
            hex.len() == 64
                && hex
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        });
        if !valid {
            return Err(format!(
                "RUNEBOX_EGRESS_DIGEST must be sha256:<64 lowercase hex digits>, got {digest:?}"
            ));
        }
        image = format!("{image}@{digest}");
    }
    println!("cargo:rustc-env=RUNEBOX_DEFAULT_EGRESS_IMAGE={image}");
    Ok(())
}
