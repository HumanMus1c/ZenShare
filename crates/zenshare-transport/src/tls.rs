//! Ephemeral self-signed TLS configuration (`rcgen` + `rustls`) for MTA HTTPS/WSS.

use std::fmt::Write as _;
use std::path::Path;
use std::sync::{Arc, OnceLock};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use rcgen::{CertificateParams, DnType, KeyPair, SanType};
use ring::digest::{SHA256, digest};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, DigitallySignedStruct, Error as RustlsError, ServerConfig, SignatureScheme,
};
use serde::{Deserialize, Serialize};
use tracing::warn;

static CRYPTO_INIT: OnceLock<()> = OnceLock::new();

pub fn ensure_rustls_provider() {
    CRYPTO_INIT.get_or_init(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

#[derive(Serialize, Deserialize)]
struct PersistedTlsIdentity {
    cert_der_b64: String,
    key_der_b64: String,
}

fn generate_self_signed_der(extra_ips: &[std::net::IpAddr]) -> Result<(Vec<u8>, Vec<u8>), String> {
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

    Ok((cert.der().to_vec(), key_pair.serialize_der()))
}

fn server_config_from_der(
    cert_der: Vec<u8>,
    key_der: Vec<u8>,
) -> Result<(Arc<ServerConfig>, String), String> {
    ensure_rustls_provider();

    let hash = digest(&SHA256, &cert_der);
    let mut fingerprint = String::with_capacity(hash.as_ref().len() * 2);
    for byte in hash.as_ref() {
        let _ = write!(fingerprint, "{byte:02x}");
    }

    let cert = CertificateDer::from(cert_der);
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der));
    let mut config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .map_err(|e| format!("rustls ServerConfig failed: {e}"))?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok((Arc::new(config), fingerprint))
}

fn persist_tls_identity(path: &Path, cert_der: &[u8], key_der: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("create dir {} failed: {e}", parent.display()))?;
    }
    let doc = PersistedTlsIdentity {
        cert_der_b64: BASE64.encode(cert_der),
        key_der_b64: BASE64.encode(key_der),
    };
    let json = serde_json::to_vec_pretty(&doc).map_err(|e| format!("serialize failed: {e}"))?;
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("lan-identity.json");
    let tmp_path = path.with_file_name(format!("{file_name}.{}.tmp", uuid::Uuid::new_v4()));
    std::fs::write(&tmp_path, json)
        .map_err(|e| format!("write {} failed: {e}", tmp_path.display()))?;
    if let Err(err) = std::fs::rename(&tmp_path, path) {
        if path.exists() {
            let _ = std::fs::remove_file(path);
            if let Err(err2) = std::fs::rename(&tmp_path, path) {
                let _ = std::fs::remove_file(&tmp_path);
                return Err(format!("rename to {} failed: {err2}", path.display()));
            }
        } else {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(format!("rename to {} failed: {err}", path.display()));
        }
    }
    Ok(())
}

fn load_persisted_tls_identity(path: &Path) -> Result<(Arc<ServerConfig>, String), String> {
    let raw = std::fs::read_to_string(path).map_err(|e| format!("read failed: {e}"))?;
    let doc: PersistedTlsIdentity =
        serde_json::from_str(&raw).map_err(|e| format!("json parse failed: {e}"))?;
    let cert_der = BASE64
        .decode(doc.cert_der_b64.trim())
        .map_err(|e| format!("cert base64 decode failed: {e}"))?;
    let key_der = BASE64
        .decode(doc.key_der_b64.trim())
        .map_err(|e| format!("key base64 decode failed: {e}"))?;
    server_config_from_der(cert_der, key_der)
}

/// Load a persisted self-signed LAN TLS identity from `identity_path`, or generate and save one.
pub fn load_or_create_persistent_server_config(
    identity_path: &Path,
) -> Result<(Arc<ServerConfig>, String), String> {
    if identity_path.exists() {
        match load_persisted_tls_identity(identity_path) {
            Ok(pair) => return Ok(pair),
            Err(err) => {
                warn!(
                    path = %identity_path.display(),
                    error = %err,
                    "[LAN-TLS] Persisted TLS identity invalid; regenerating"
                );
            }
        }
    }

    let (cert_der, key_der) = generate_self_signed_der(&[])?;
    let (cfg, fingerprint) = server_config_from_der(cert_der.clone(), key_der.clone())?;
    if let Err(err) = persist_tls_identity(identity_path, &cert_der, &key_der) {
        warn!(
            path = %identity_path.display(),
            error = %err,
            "[LAN-TLS] Failed persisting TLS identity; continuing with in-memory key"
        );
    }
    Ok((cfg, fingerprint))
}

/// Build an ephemeral TLS server config plus its lowercase hex SHA-256 certificate fingerprint.
pub fn build_ephemeral_server_config_with_fingerprint(
    extra_ips: &[std::net::IpAddr],
) -> Result<(Arc<ServerConfig>, String), String> {
    let (cert_der, key_der) = generate_self_signed_der(extra_ips)?;
    server_config_from_der(cert_der, key_der)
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

    #[test]
    fn persistent_server_config_reuses_fingerprint_across_loads() {
        let dir = tempfile::tempdir().expect("tempdir");
        let id_path = dir.path().join("nested").join("lan-identity.json");

        let (_cfg1, fp1) = load_or_create_persistent_server_config(&id_path).expect("first create");
        assert!(id_path.exists());
        assert_eq!(fp1.len(), 64);

        let (_cfg2, fp2) = load_or_create_persistent_server_config(&id_path).expect("second load");
        assert_eq!(fp1, fp2);
    }

    #[test]
    fn persistent_server_config_recovers_from_corrupt_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let id_path = dir.path().join("lan-identity.json");
        std::fs::write(&id_path, b"{not valid json").expect("write corrupt");

        let (_cfg1, fp1) =
            load_or_create_persistent_server_config(&id_path).expect("recover and regenerate");
        assert_eq!(fp1.len(), 64);

        let (_cfg2, fp2) =
            load_or_create_persistent_server_config(&id_path).expect("reload regenerated");
        assert_eq!(fp1, fp2);
    }
}
