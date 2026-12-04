//! Xiaomi MiShare PC pinned TLS identity (`res/aO.bks` / `MiDropTransfer.dll`).

use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

use crate::tls::ensure_rustls_provider;

/// Expected SHA-256 fingerprint of the pinned `OU=Mi, O=Mi, L=Beijing, S=Beijing, C=CN` cert.
pub const MISHARE_PINNED_CERT_SHA256: &str =
    "af74e29aa73a1880fd8dff5097152bbdc52ecedf0b429788268da97b991eda45";

const BUILTIN_MISHARE_CERT_PEM: &str = "\
-----BEGIN CERTIFICATE-----\n\
MIIDeTCCAmGgAwIBAgIUfkXtvgY22DRk7wpnOmUvSv6y/N4wDQYJKoZIhvcNAQEL\n\
BQAwSzELMAkGA1UEBhMCQ04xEDAOBgNVBAgMB0JlaWppbmcxEDAOBgNVBAcMB0Jl\n\
aWppbmcxCzAJBgNVBAoMAk1pMQswCQYDVQQLDAJNaTAgFw0xOTA3MTEwODQ4MzVa\n\
GA8yMTAxMDgzMDA4NDgzNVowSzELMAkGA1UEBhMCQ04xEDAOBgNVBAgMB0JlaWpp\n\
bmcxEDAOBgNVBAcMB0JlaWppbmcxCzAJBgNVBAoMAk1pMQswCQYDVQQLDAJNaTCC\n\
ASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAM/BE8n0Cf/BnT/Wxn98b8KW\n\
jWG7wox4mAxytP0blGXzh+He8Xdad/ryV6Xn/cCnMoUthAbRGtB+B+CxBWZaTjlj\n\
Jv+34MkJkomtXAi69eQoahi1cFIhwObCCa0VgSL3thgpqABSM4wQRQ0DN7Lfoyda\n\
OiyMBAtXXsL7VX3qu2UmWSOnFUq4deJgJRqk3TMSm6EppGSwh/P6r9FUsksiUYAP\n\
sRBBwPmJ2HyWIRI8j5TVOluXwSh7J9hlwE0FuW4e404oqqKF1Ohck3l+BqR+gfUk\n\
+pVfFFi7Gw39t6PP107TTv6ml/edHL++sSWUi+LZTdxntqr2w60/E88ch4D9zgkC\n\
AwEAAaNTMFEwHQYDVR0OBBYEFFaytxZNNW35fS2sOOaZ9Q9Sh+gvMB8GA1UdIwQY\n\
MBaAFFaytxZNNW35fS2sOOaZ9Q9Sh+gvMA8GA1UdEwEB/wQFMAMBAf8wDQYJKoZI\n\
hvcNAQELBQADggEBAHMdhja7WH9ugCViDMqxQP/C4bBaTtzRW2U4Le6CjqMD0NGh\n\
2t7/ZARYluyhyN91F2qsBVOOfsPkouEYBdeQxS28S/hsVPcpkPaVr3E4MXfS4t4p\n\
XeAik60vso74bL2CFc3X0EyAWbfWHRIPguAn0kq2qCeSbjSQq4IpLCWPcDanUxvm\n\
Aro+n8Czn1S9DkVLmmZ/wmgKmyTynxC09W/F1lrAD2oHDwjLd8gRQ8Iv3eHTg84D\n\
VmXw9P9Mee7Ur71EtO4uCZIEFFhZpKdM0ZzJ5wsC0+LBbBuSWU588kj2Pd4AA0MV\n\
5ppg0nf00MfkU12wuVbp1qQ+9d0NuQQHYquU+Gs=\n\
-----END CERTIFICATE-----";

const BUILTIN_MISHARE_KEY_PEM: &str = "\
-----BEGIN PRIVATE KEY-----\n\
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQDPwRPJ9An/wZ0/\n\
1sZ/fG/Clo1hu8KMeJgMcrT9G5Rl84fh3vF3Wnf68lel5/3ApzKFLYQG0RrQfgfg\n\
sQVmWk45Yyb/t+DJCZKJrVwIuvXkKGoYtXBSIcDmwgmtFYEi97YYKagAUjOMEEUN\n\
Azey36MnWjosjAQLV17C+1V96rtlJlkjpxVKuHXiYCUapN0zEpuhKaRksIfz+q/R\n\
VLJLIlGAD7EQQcD5idh8liESPI+U1Tpbl8EoeyfYZcBNBbluHuNOKKqihdToXJN5\n\
fgakfoH1JPqVXxRYuxsN/bejz9dO007+ppf3nRy/vrEllIvi2U3cZ7aq9sOtPxPP\n\
HIeA/c4JAgMBAAECggEAFSDUq2A3OBxvqpNkIoj8MLTw8fSPZ4vIItPzlh4c7HVk\n\
51KuCe5Yb1wAD+5U/yfB2otzduIDMRrwICjAnNUoSWvNBoqjwK5JidjomDazVR3L\n\
FHI3VxL5tD4dj821EWJR0YlC/a1ecqsg6p7eJkHaLOFfMzKWIrUi/P9khWa+4h1i\n\
NxMQ2r/avWBGfUs2cx5WE4H56SeOiIBOJwujLy203uGsltAfCXmF7n2QB73oBRW2\n\
+e9ySDVlMrzBqoU0StmuBmRLv9uZn/+Kx4iRlF1StqF/SRc3m7NA3RWvsInxpiCl\n\
I9Jk8jlv3vqwd76kp+EJPh/MhsZkgut7Zo0YiFW7kQKBgQD6tImSQdgG4ccew2WS\n\
wPCpBYMCYGzXnkalN2imRJoyE4Ud5ifzheTC7wPrAif4q0rK0kmFoCI1e1fYarib\n\
WdT5AScklGWcBCeMHzZKOTtKS+4E7BLVUatupbYfDdiVQAS/qQ6z5yoaJPh+c6Bt\n\
5WPmXVKgEkTW7kqfDsEeCZ30DQKBgQDUJFIslO3lhogNijpsMfVYvsFZkjVV6pXJ\n\
tsaWusrMyEfqhxAq4SEOBjJb9h4zeFucrlrIvVOhber52VtWFA8xFkKLsgtskVnp\n\
FT6qwM3zLa5qrDxu2cgYP58GY+TQcIJ1z/v08NLM0K4FbpQxZ7/z4JpOYjHlA3pW\n\
8buWHsDW7QKBgQC1k5CYF4xI37mB9G9arNcg89cBH6l1OTNdchYfZkxvvGeLUijZ\n\
Xb5j2QzzZupgVl+jKk8JswNTzPPA0PrHuXZgqo8ZFUnKh8/E0s5VT8I7e2b2taym\n\
R7JsPyT6tOKKpoVJ8z2s2t5JdUFtBH3LWnrSXAD94n1tVcVCEkOYZ8q4+QKBgA9D\n\
KbJRaKgpvKIUvs1H7tnap3h1P2cWAH7JqpHvkGWZRytFWlFrbwBeS8M3+sZDM3wb\n\
QybMEDc9/DjLfXm86bbjXhhEz/OYpXpSb/bC9k43jCPajmJ/QpkUArHn/+9LGOe2\n\
9e6SYOghX1O+t+SyDSpTj2ZyRBqw3F1i+Nb9EWylAoGBAPqrTw/hD04BNiFrcoKN\n\
z/9t33/6GMA4bjTdhyFJf0B4sLMYI/IA2sWjeBspSMGfESUc1POtwyR68+VxAlxc\n\
5ltgbjR0G8hefTtkyE7LKmq51zSlAK3lKsPn6u8o3NYvEGdyJfkTPTtbtQh4SKH1\n\
7k/q6PPbdBIfDcQ3O5k9qtYw\n\
-----END PRIVATE KEY-----";

fn decode_pem_block(pem: &str, begin_marker: &str, end_marker: &str) -> Result<Vec<u8>, String> {
    let start = pem
        .find(begin_marker)
        .ok_or_else(|| format!("missing PEM header {begin_marker}"))?;
    let body_start = start + begin_marker.len();
    let end = pem[body_start..]
        .find(end_marker)
        .ok_or_else(|| format!("missing PEM footer {end_marker}"))?;
    let b64: String = pem[body_start..body_start + end]
        .chars()
        .filter(|ch| !ch.is_ascii_whitespace())
        .collect();
    BASE64
        .decode(b64)
        .map_err(|e| format!("invalid base64 in PEM block: {e}"))
}

fn load_pem_pair_strings() -> Result<(String, String), String> {
    match (
        std::env::var("ZENSHARE_MISHARE_CERT_PEM").ok(),
        std::env::var("ZENSHARE_MISHARE_KEY_PEM").ok(),
    ) {
        (Some(cert_path), Some(key_path)) => {
            let cert_pem = std::fs::read_to_string(&cert_path)
                .map_err(|e| format!("read ZENSHARE_MISHARE_CERT_PEM ({cert_path}): {e}"))?;
            let key_pem = std::fs::read_to_string(&key_path)
                .map_err(|e| format!("read ZENSHARE_MISHARE_KEY_PEM ({key_path}): {e}"))?;
            Ok((cert_pem, key_pem))
        }
        (Some(_), None) | (None, Some(_)) => Err(
            "ZENSHARE_MISHARE_CERT_PEM and ZENSHARE_MISHARE_KEY_PEM must both be set".to_owned(),
        ),
        (None, None) => Ok((
            BUILTIN_MISHARE_CERT_PEM.to_owned(),
            BUILTIN_MISHARE_KEY_PEM.to_owned(),
        )),
    }
}

/// Build the `rustls::ServerConfig` presenting Xiaomi's pinned MiShare PC certificate.
pub fn build_mishare_server_config() -> Result<Arc<ServerConfig>, String> {
    ensure_rustls_provider();
    let (cert_pem, key_pem) = load_pem_pair_strings()?;
    let cert_der = decode_pem_block(
        &cert_pem,
        "-----BEGIN CERTIFICATE-----",
        "-----END CERTIFICATE-----",
    )?;
    let key_der = decode_pem_block(
        &key_pem,
        "-----BEGIN PRIVATE KEY-----",
        "-----END PRIVATE KEY-----",
    )?;

    let certs = vec![CertificateDer::from(cert_der)];
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der));

    let mut cfg = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| format!("rustls MiShare ServerConfig failed: {e}"))?;
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use ring::digest::{SHA256, digest};

    use super::*;

    #[test]
    fn mishare_server_config_loads_and_matches_pinned_bks_sha256() {
        let cert_der = decode_pem_block(
            BUILTIN_MISHARE_CERT_PEM,
            "-----BEGIN CERTIFICATE-----",
            "-----END CERTIFICATE-----",
        )
        .expect("decode builtin cert");
        let hash = digest(&SHA256, &cert_der);
        let mut hex = String::with_capacity(64);
        for b in hash.as_ref() {
            let _ = write!(hex, "{b:02x}");
        }
        assert_eq!(hex, MISHARE_PINNED_CERT_SHA256);

        let cfg = build_mishare_server_config().expect("build rustls MiShare server config");
        assert_eq!(cfg.alpn_protocols, vec![b"http/1.1".to_vec()]);
    }
}
