//! Ephemeral self-signed TLS configuration (`rcgen` + `rustls`) for MTA HTTPS/WSS.

use std::fmt::Write as _;
use std::sync::{Arc, OnceLock};

use rcgen::{CertificateParams, DnType, KeyPair, SanType};
use ring::digest::{SHA256, digest};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, DigitallySignedStruct, Error as RustlsError, ServerConfig, SignatureScheme,
};

static CRYPTO_INIT: OnceLock<()> = OnceLock::new();

pub fn ensure_rustls_provider() {
    CRYPTO_INIT.get_or_init(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

/// Build an ephemeral TLS server config plus its lowercase hex SHA-256 certificate fingerprint.
pub fn build_ephemeral_server_config_with_fingerprint(
    extra_ips: &[std::net::IpAddr],
) -> Result<(Arc<ServerConfig>, String), String> {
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
    let hash = digest(&SHA256, cert_der.as_ref());
    let mut fingerprint = String::with_capacity(hash.as_ref().len() * 2);
    for byte in hash.as_ref() {
        let _ = write!(fingerprint, "{byte:02x}");
    }
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der()));

    let mut config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .map_err(|e| format!("rustls ServerConfig failed: {e}"))?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok((Arc::new(config), fingerprint))
}

/// Build an ephemeral TLS server config accepting SANs for loopback and Windows Wi-Fi Direct (`192.168.137.1`).
pub fn build_ephemeral_server_config(
    extra_ips: &[std::net::IpAddr],
) -> Result<Arc<ServerConfig>, String> {
    build_ephemeral_server_config_with_fingerprint(extra_ips).map(|(cfg, _)| cfg)
}

#[derive(Debug)]
struct AcceptAnyMtaServerCert;

impl ServerCertVerifier for AcceptAnyMtaServerCert {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::ED25519,
        ]
    }
}

/// Build an ephemeral TLS client config accepting peer self-signed certs on direct MTA P2P sockets.
#[must_use]
pub fn build_mta_client_config() -> Arc<ClientConfig> {
    ensure_rustls_provider();
    let cfg = ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyMtaServerCert))
        .with_no_client_auth();
    Arc::new(cfg)
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use tokio::net::{TcpListener, TcpStream};
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    use super::*;

    #[tokio::test]
    async fn ephemeral_server_accepts_tls12_client() {
        let server_cfg = build_ephemeral_server_config(&[]).expect("build server config");
        let acceptor = TlsAcceptor::from(server_cfg);
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr: SocketAddr = listener.local_addr().expect("local addr");

        let server_task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.expect("accept");
            let tls = acceptor.accept(tcp).await.expect("server tls accept");
            tls.get_ref().1.protocol_version()
        });

        let client_cfg = ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS12])
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyMtaServerCert))
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(client_cfg));
        let tcp = TcpStream::connect(addr).await.expect("connect");
        let server_name = ServerName::try_from("localhost").expect("server name");
        let tls = connector
            .connect(server_name, tcp)
            .await
            .expect("client tls connect");
        let client_proto = tls.get_ref().1.protocol_version();
        let server_proto = server_task.await.expect("server join");

        assert_eq!(client_proto, Some(rustls::ProtocolVersion::TLSv1_2));
        assert_eq!(server_proto, Some(rustls::ProtocolVersion::TLSv1_2));
    }
}
