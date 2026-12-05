//! Process-wide rustls provider for the KCL HTTPS client.
//!
//! reqwest 0.12 selects ring when its `rustls-tls` feature is on and no
//! process-default provider is installed. ring 0.17 has no ML-KEM. The
//! aws-lc-rs provider built into rustls 0.23.22+ implements `X25519MLKEM768`
//! and, from 0.23.48, lists that hybrid first.

use anyhow::{anyhow, Result};
use rustls::NamedGroup;

/// Install rustls's aws-lc-rs provider so a later reqwest client prefers `X25519MLKEM768`.
///
/// Classical X25519 and P-256 stay in that provider's default group list. The
/// Zoo client can be aimed at whatever host the caller sets (`ZOO_HOST`,
/// `KITTYCAD_HOST`, an engine address, or a coredump base URL), so those
/// groups are not removed.
pub fn install_aws_lc_provider() -> Result<()> {
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    // Already-installed is fine when this is the provider a previous call set.
    let _ = provider.install_default();
    let installed = rustls::crypto::CryptoProvider::get_default()
        .ok_or_else(|| anyhow!("rustls has no process-default crypto provider"))?;
    let first = installed.kx_groups.first().map(|group| group.name());
    if first != Some(NamedGroup::X25519MLKEM768) {
        return Err(anyhow!(
            "reqwest TLS provider does not prefer X25519MLKEM768 (first group: {first:?})"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::install_aws_lc_provider;
    use rustls::NamedGroup;

    #[test]
    fn aws_lc_provider_prefers_hybrid_and_keeps_classical_groups() {
        install_aws_lc_provider().expect("aws-lc-rs provider");
        let provider = rustls::crypto::CryptoProvider::get_default().expect("process default");
        let names: Vec<NamedGroup> = provider.kx_groups.iter().map(|group| group.name()).collect();
        assert_eq!(names.first().copied(), Some(NamedGroup::X25519MLKEM768));
        assert!(names.contains(&NamedGroup::X25519));
        assert!(names.contains(&NamedGroup::secp256r1));

        // reqwest copies CryptoProvider::get_default() inside ClientBuilder::build
        // when the rustls backend is selected and a process default is installed.
        reqwest::Client::builder()
            .build()
            .expect("reqwest client using the aws-lc-rs provider");
    }
}
