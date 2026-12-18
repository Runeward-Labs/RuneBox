//! The rustls crypto provider every TLS client and server in the workspace
//! uses: aws-lc-rs, with rustls' default suites and hybrid post-quantum key
//! exchange (X25519MLKEM768).

use std::sync::Arc;

use rustls::crypto::CryptoProvider;

/// Returns the workspace crypto provider, for `builder_with_provider`.
pub fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// Installs the workspace provider as the process default, for clients that
/// look it up themselves (reqwest and oci-client are built without a bundled
/// provider). A no-op once any process default is set.
pub fn install_default() {
    if CryptoProvider::get_default().is_none() {
        // Losing a race to another installer is fine: a default is set.
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    }
}
