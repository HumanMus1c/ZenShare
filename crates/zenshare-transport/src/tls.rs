//! Ephemeral self-signed TLS configuration (`rcgen` + `rustls`) for MTA HTTPS/WSS.

use std::sync::{Arc, OnceLock};

use rcgen::{CertificateParams, DnType, KeyPair, SanType};
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

static CRYPTO_INIT: OnceLock<()> = OnceLock::new();

pub fn ensure_rustls_provider() {
    CRYPTO_INIT.get_or_init(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

/// Build an ephemeral TLS server config accepting SANs for loopback and Windows Wi-Fi Direct (`192.168.137.1`).
pub fn build_ephemeral_server_config(
    extra_ips: &[std::net::IpAddr],
) -> Result<Arc<ServerConfig>, String> {
    ensure_rustls_provider();

    let mut params =
        CertificateParams::new(vec!["localhost".to_owned(), "zenshare.local".to_owned()])
            .map_err(|e| format!("cert params failed: {e}"))?;
    params
        .distinguished_name
        .push(DnType::CommonName, "ZenShare MTA");
    params
        .subject_alt_names
        .push(SanType::IpAddress(std::net::IpAddr::V4(
            std::net::Ipv4Addr::LOCALHOST,
        )));
    params
        .subject_alt_names
        .push(SanType::IpAddress(std::net::IpAddr::V4(
            std::net::Ipv4Addr::new(192, 168, 137, 1),
        )));
    params
        .subject_alt_names
        .push(SanType::IpAddress(std::net::IpAddr::V4(
            std::net::Ipv4Addr::new(192, 168, 49, 1),
        )));
    for ip in extra_ips {
        params.subject_alt_names.push(SanType::IpAddress(*ip));
    }

    let key_pair = KeyPair::generate().map_err(|e| format!("keygen failed: {e}"))?;
    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| format!("self-sign failed: {e}"))?;

    let cert_der: CertificateDer<'static> = cert.der().clone();
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der()));

    let mut config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .map_err(|e| format!("rustls ServerConfig failed: {e}"))?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}
