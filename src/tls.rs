//! Pure-Rust TLS 1.3 / 1.2 connector for Redis backed by `rustls` (`ring`).

use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, OnceLock};

use docklet_driver_api::DatabaseError;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature};
use rustls::{ClientConfig, DigitallySignedStruct, Error as RustlsError, SignatureScheme};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use tokio::net::TcpStream;
use tokio_rustls::{TlsConnector, client::TlsStream};

#[allow(deprecated)]
fn ring_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

/// Accepts self-signed and private-CA certificates (matching `sslMode = prefer | require`)
/// while still verifying TLS 1.2 / 1.3 handshake signatures via `ring`.
#[derive(Debug)]
struct NoVerifyServerCertVerifier {
    supported: WebPkiSupportedAlgorithms,
}

impl NoVerifyServerCertVerifier {
    fn new() -> Self {
        Self { supported: ring_provider().signature_verification_algorithms }
    }
}

impl ServerCertVerifier for NoVerifyServerCertVerifier {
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
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls12_signature(message, cert, dss, &self.supported)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls13_signature(message, cert, dss, &self.supported)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported.supported_schemes()
    }
}

/// Converts a Redis host string (DNS name, IPv4, IPv6, bracketed IPv6, or non-RFC local name)
/// into a `rustls` `ServerName` without panicking.
pub fn server_name_for_domain(domain: &str) -> ServerName<'static> {
    let trimmed = domain.trim();
    let candidate = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    if !candidate.is_empty() {
        if let Ok(ip) = candidate.parse::<IpAddr>() {
            return ServerName::IpAddress(ip.into());
        }
        if let Ok(name) = ServerName::try_from(candidate.to_owned()) {
            return name;
        }
    }
    ServerName::IpAddress(IpAddr::V4(Ipv4Addr::UNSPECIFIED).into())
}

fn tls_connector() -> Result<TlsConnector, DatabaseError> {
    static CONFIG: OnceLock<Result<Arc<ClientConfig>, String>> = OnceLock::new();
    let cfg = CONFIG
        .get_or_init(|| {
            let config = ClientConfig::builder_with_provider(Arc::new(ring_provider()))
                .with_safe_default_protocol_versions()
                .map_err(|e| format!("TLS protocol config error: {e}"))?
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(NoVerifyServerCertVerifier::new()))
                .with_no_client_auth();
            Ok(Arc::new(config))
        })
        .clone()
        .map_err(|message| DatabaseError::ConnectionFailed { message })?;
    Ok(TlsConnector::from(cfg))
}

pub async fn connect_tls(stream: TcpStream, host: &str) -> Result<TlsStream<TcpStream>, DatabaseError> {
    let connector = tls_connector()?;
    let server_name = server_name_for_domain(host);
    connector
        .connect(server_name, stream)
        .await
        .map_err(|err| DatabaseError::ConnectionFailed {
            message: format!("TLS 握手失败：{err}"),
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_name_handles_dns_ip_ipv6_and_docker_names() {
        assert!(matches!(server_name_for_domain("redis.example.com"), ServerName::DnsName(_)));
        assert!(matches!(server_name_for_domain("127.0.0.1"), ServerName::IpAddress(_)));
        assert!(matches!(server_name_for_domain("[::1]"), ServerName::IpAddress(_)));
        assert!(matches!(server_name_for_domain("invalid host!"), ServerName::IpAddress(_)));
    }
}
