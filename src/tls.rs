//! rustls needs a process-wide crypto provider (reqwest `rustls-no-provider`); ring is the only one compiled in.
use std::sync::Once;

/// `reqwest::Client::builder()` with the provider installed. Use it instead of calling reqwest directly.
pub fn client_builder() -> reqwest::ClientBuilder {
    static INSTALL: Once = Once::new();
    INSTALL.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
    reqwest::Client::builder()
}
