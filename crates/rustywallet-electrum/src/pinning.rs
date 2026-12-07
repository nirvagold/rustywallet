//! SSL certificate pinning for enhanced security.
//!
//! This module provides certificate pinning functionality to prevent
//! man-in-the-middle attacks by verifying server certificates against
//! known fingerprints while preserving full cryptographic TLS handshake
//! signature verification and WebPKI CA validation for unpinned servers.

use std::collections::HashMap;
use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, RootCertStore, SignatureScheme};
use sha2::{Digest, Sha256};

use crate::error::{ElectrumError, Result};

/// Certificate fingerprint (SHA-256 hash of DER-encoded certificate).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CertFingerprint([u8; 32]);

impl CertFingerprint {
    /// Create a fingerprint from raw bytes.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Create a fingerprint from hex string.
    pub fn from_hex(hex: &str) -> Result<Self> {
        let bytes = hex::decode(hex)
            .map_err(|e| ElectrumError::TlsError(format!("Invalid hex fingerprint: {}", e)))?;

        if bytes.len() != 32 {
            return Err(ElectrumError::TlsError(format!(
                "Fingerprint must be 32 bytes, got {}",
                bytes.len()
            )));
        }

        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        Ok(Self(arr))
    }

    /// Calculate fingerprint from a DER-encoded certificate.
    pub fn from_certificate(cert_der: &[u8]) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(cert_der);
        let result = hasher.finalize();
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&result);
        Self(arr)
    }

    /// Get the fingerprint as bytes.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Get the fingerprint as hex string.
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }
}

impl std::fmt::Display for CertFingerprint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.to_hex())
    }
}

/// Certificate pin store for multiple servers.
#[derive(Debug, Clone, Default)]
pub struct CertPinStore {
    pins: HashMap<String, Vec<CertFingerprint>>,
}

impl CertPinStore {
    /// Create a new empty pin store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a certificate pin for a server.
    ///
    /// Multiple pins can be added for the same server (for certificate rotation).
    pub fn add_pin(&mut self, server: impl Into<String>, fingerprint: CertFingerprint) {
        self.pins
            .entry(server.into())
            .or_default()
            .push(fingerprint);
    }

    /// Add a certificate pin from hex string.
    pub fn add_pin_hex(&mut self, server: impl Into<String>, hex: &str) -> Result<()> {
        let fingerprint = CertFingerprint::from_hex(hex)?;
        self.add_pin(server, fingerprint);
        Ok(())
    }

    /// Check if a certificate is pinned for a server.
    pub fn verify(&self, server: &str, cert_der: &[u8]) -> bool {
        let fingerprint = CertFingerprint::from_certificate(cert_der);

        if let Some(pins) = self.pins.get(server) {
            pins.contains(&fingerprint)
        } else {
            // No pins for this server - allow any certificate
            true
        }
    }

    /// Get all pins for a server.
    pub fn get_pins(&self, server: &str) -> Option<&[CertFingerprint]> {
        self.pins.get(server).map(|v| v.as_slice())
    }

    /// Check if any pins are configured for a server.
    pub fn has_pins(&self, server: &str) -> bool {
        self.pins.contains_key(server)
    }

    /// Remove all pins for a server.
    pub fn remove_pins(&mut self, server: &str) {
        self.pins.remove(server);
    }

    /// Get the number of servers with pins.
    pub fn server_count(&self) -> usize {
        self.pins.len()
    }
}

/// Build the default WebPKI server verifier backed by `webpki_roots::TLS_SERVER_ROOTS`
/// and the `ring` crypto provider.
/// Return the `ring` TLS crypto provider.
///
/// `rustls 0.23.48` deprecated `ring::default_provider` because `ring` does not
/// implement post-quantum key exchange; `rustywallet-electrum` intentionally
/// uses `ring` to keep builds portable without requiring CMake/NASM (`aws-lc-rs`).
#[allow(deprecated)]
pub(crate) fn ring_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

fn build_webpki_verifier() -> Arc<dyn ServerCertVerifier> {
    let root_store = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let provider = Arc::new(ring_provider());
    WebPkiServerVerifier::builder_with_provider(Arc::new(root_store), provider)
        .build()
        .expect("Failed to construct WebPkiServerVerifier from webpki-roots")
}

/// Certificate verifier with pinning support.
///
/// - For pinned servers, checks the leaf certificate SHA-256 fingerprint against
///   the pin store and always verifies the TLS 1.2 / TLS 1.3 handshake signature
///   cryptographically against the certificate's public key.
/// - For unpinned servers:
///   - When `allow_unpinned == true`, delegates full CA chain and hostname
///     verification to a real [`WebPkiServerVerifier`] backed by
///     `webpki_roots::TLS_SERVER_ROOTS`.
///   - When `allow_unpinned == false` (strict mode), rejects the connection.
#[derive(Debug)]
pub struct PinningVerifier {
    pin_store: CertPinStore,
    allow_unpinned: bool,
    webpki_verifier: Arc<dyn ServerCertVerifier>,
}

impl PinningVerifier {
    /// Create a new pinning verifier.
    ///
    /// # Arguments
    /// * `pin_store` - Store containing certificate pins
    /// * `allow_unpinned` - If true, verify unpinned servers using trusted WebPKI CAs
    pub fn new(pin_store: CertPinStore, allow_unpinned: bool) -> Self {
        Self {
            pin_store,
            allow_unpinned,
            webpki_verifier: build_webpki_verifier(),
        }
    }

    /// Create a verifier that requires all servers to have pins.
    pub fn strict(pin_store: CertPinStore) -> Self {
        Self::new(pin_store, false)
    }

    /// Create a verifier that allows unpinned servers (verified via WebPKI CAs).
    pub fn permissive(pin_store: CertPinStore) -> Self {
        Self::new(pin_store, true)
    }
}

impl ServerCertVerifier for PinningVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        let server = match server_name {
            ServerName::DnsName(name) => name.as_ref().to_string(),
            ServerName::IpAddress(ip) => std::net::IpAddr::from(*ip).to_string(),
            _ => return Err(rustls::Error::General("Invalid server name".into())),
        };

        // Check if server has pins
        if !self.pin_store.has_pins(&server) {
            if self.allow_unpinned {
                // Delegate to real WebPKI CA verification instead of blindly accepting!
                return self.webpki_verifier.verify_server_cert(
                    end_entity,
                    intermediates,
                    server_name,
                    ocsp_response,
                    now,
                );
            } else {
                return Err(rustls::Error::General(format!(
                    "No certificate pins for server: {}",
                    server
                )));
            }
        }

        // Verify leaf certificate against configured pins
        if self.pin_store.verify(&server, end_entity.as_ref()) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(format!(
                "Certificate fingerprint mismatch for server: {}",
                server
            )))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &ring_provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &ring_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        ring_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Builder for creating TLS config with certificate pinning.
pub struct PinningConfigBuilder {
    pin_store: CertPinStore,
    allow_unpinned: bool,
}

impl PinningConfigBuilder {
    /// Create a new builder.
    pub fn new() -> Self {
        Self {
            pin_store: CertPinStore::new(),
            allow_unpinned: true,
        }
    }

    /// Add a certificate pin.
    pub fn pin(mut self, server: impl Into<String>, fingerprint: CertFingerprint) -> Self {
        self.pin_store.add_pin(server, fingerprint);
        self
    }

    /// Add a certificate pin from hex.
    pub fn pin_hex(mut self, server: impl Into<String>, hex: &str) -> Result<Self> {
        self.pin_store.add_pin_hex(server, hex)?;
        Ok(self)
    }

    /// Set whether to allow connections to unpinned servers (verified via WebPKI CAs).
    pub fn allow_unpinned(mut self, allow: bool) -> Self {
        self.allow_unpinned = allow;
        self
    }

    /// Build the TLS configuration.
    pub fn build(self) -> rustls::ClientConfig {
        let provider = Arc::new(ring_provider());
        let verifier = PinningVerifier::new(self.pin_store, self.allow_unpinned);

        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("valid default TLS protocol versions")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_no_client_auth()
    }

    /// Get the pin store.
    pub fn pin_store(&self) -> &CertPinStore {
        &self.pin_store
    }
}

impl Default for PinningConfigBuilder {
    fn default() -> Self {
        Self::new()
    }
}

/// Known certificate fingerprints for popular Electrum servers.
pub mod known_pins {
    use super::CertFingerprint;

    /// Get fingerprint for electrum.blockstream.info (if known).
    /// Note: These fingerprints may change when certificates are rotated.
    pub fn blockstream() -> Option<CertFingerprint> {
        // Certificate fingerprints change over time
        // Users should verify and update these periodically
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    use rustls::server::ResolvesServerCert;
    use rustls::sign::{CertifiedKey, Signer, SigningKey};
    use rustls::{
        ClientConnection, ProtocolVersion, ServerConfig, ServerConnection, SignatureAlgorithm,
    };
    use std::time::Duration;

    /// Self-signed ECDSA P-256 X.509 v3 certificate for `pinned.example.com`
    /// (valid 2026-12-07 through 2036-12-04).
    const TEST_SELF_SIGNED_CERT_DER: &[u8] = &[
        0x30, 0x82, 0x01, 0x8e, 0x30, 0x82, 0x01, 0x33, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x14,
        0x40, 0x23, 0x01, 0xef, 0xd5, 0x63, 0x97, 0x5d, 0xd2, 0xad, 0x92, 0xae, 0x67, 0xfd, 0x01,
        0xa9, 0x82, 0xee, 0x89, 0x26, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04,
        0x03, 0x02, 0x30, 0x1d, 0x31, 0x1b, 0x30, 0x19, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x12,
        0x70, 0x69, 0x6e, 0x6e, 0x65, 0x64, 0x2e, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e,
        0x63, 0x6f, 0x6d, 0x30, 0x1e, 0x17, 0x0d, 0x32, 0x36, 0x31, 0x32, 0x30, 0x37, 0x31, 0x33,
        0x33, 0x38, 0x31, 0x38, 0x5a, 0x17, 0x0d, 0x33, 0x36, 0x31, 0x32, 0x30, 0x34, 0x31, 0x33,
        0x33, 0x38, 0x31, 0x38, 0x5a, 0x30, 0x1d, 0x31, 0x1b, 0x30, 0x19, 0x06, 0x03, 0x55, 0x04,
        0x03, 0x0c, 0x12, 0x70, 0x69, 0x6e, 0x6e, 0x65, 0x64, 0x2e, 0x65, 0x78, 0x61, 0x6d, 0x70,
        0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d, 0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48,
        0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03,
        0x42, 0x00, 0x04, 0x67, 0x3f, 0x05, 0xa1, 0x20, 0xa4, 0xeb, 0x42, 0x37, 0x48, 0xfc, 0x94,
        0x8f, 0xe8, 0x14, 0xb2, 0xee, 0xf4, 0x72, 0xde, 0x0f, 0x77, 0x70, 0x0e, 0x88, 0x39, 0x2e,
        0xe4, 0xc2, 0x1a, 0xfc, 0x63, 0x3e, 0x00, 0x7b, 0xa2, 0x0f, 0xfd, 0x5a, 0x8e, 0xb7, 0xcc,
        0xc9, 0x0d, 0xe7, 0x17, 0x39, 0xcf, 0x2e, 0x22, 0xf6, 0x47, 0x25, 0xea, 0x4e, 0x59, 0xcf,
        0x09, 0x75, 0x0e, 0x17, 0xe8, 0x4e, 0xac, 0xa3, 0x51, 0x30, 0x4f, 0x30, 0x1d, 0x06, 0x03,
        0x55, 0x1d, 0x0e, 0x04, 0x16, 0x04, 0x14, 0x88, 0x10, 0x2f, 0x9f, 0x5b, 0x7e, 0xae, 0xdb,
        0x81, 0xbf, 0x39, 0xfb, 0x55, 0x35, 0x16, 0x07, 0x64, 0x13, 0x6d, 0x64, 0x30, 0x0f, 0x06,
        0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0xff, 0x30,
        0x1d, 0x06, 0x03, 0x55, 0x1d, 0x11, 0x04, 0x16, 0x30, 0x14, 0x82, 0x12, 0x70, 0x69, 0x6e,
        0x6e, 0x65, 0x64, 0x2e, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d,
        0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x03, 0x49, 0x00,
        0x30, 0x46, 0x02, 0x21, 0x00, 0xe1, 0x78, 0x99, 0x8a, 0x02, 0xe1, 0xd0, 0xbd, 0xf3, 0x9f,
        0x3f, 0x97, 0x27, 0x4d, 0x3b, 0x61, 0x46, 0x1b, 0x11, 0x8f, 0xbb, 0xfa, 0xe2, 0xcc, 0x34,
        0x6e, 0x6e, 0xf3, 0x72, 0x93, 0xd5, 0x1c, 0x02, 0x21, 0x00, 0xe7, 0xc8, 0xdc, 0x71, 0xef,
        0x61, 0x94, 0x49, 0x84, 0x38, 0x55, 0x30, 0x14, 0x87, 0x77, 0x57, 0xe5, 0x5d, 0x75, 0x3d,
        0xaa, 0x3e, 0x5c, 0x3c, 0xd7, 0x87, 0xae, 0x57, 0xf4, 0x86, 0x2e, 0xad,
    ];

    /// Matching PKCS#8 private key for `TEST_SELF_SIGNED_CERT_DER`.
    const TEST_PRIVATE_KEY_PKCS8_DER: &[u8] = &[
        0x30, 0x81, 0x87, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d,
        0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x04, 0x6d, 0x30,
        0x6b, 0x02, 0x01, 0x01, 0x04, 0x20, 0xdd, 0x41, 0xf1, 0x49, 0x98, 0x22, 0xe8, 0xd7, 0xe7,
        0xb6, 0x4d, 0xff, 0xc4, 0x1d, 0x62, 0xda, 0x38, 0x5e, 0x31, 0x27, 0x01, 0x80, 0xec, 0xae,
        0x4d, 0x9f, 0xd0, 0xa9, 0x16, 0x28, 0xbf, 0xf1, 0xa1, 0x44, 0x03, 0x42, 0x00, 0x04, 0x67,
        0x3f, 0x05, 0xa1, 0x20, 0xa4, 0xeb, 0x42, 0x37, 0x48, 0xfc, 0x94, 0x8f, 0xe8, 0x14, 0xb2,
        0xee, 0xf4, 0x72, 0xde, 0x0f, 0x77, 0x70, 0x0e, 0x88, 0x39, 0x2e, 0xe4, 0xc2, 0x1a, 0xfc,
        0x63, 0x3e, 0x00, 0x7b, 0xa2, 0x0f, 0xfd, 0x5a, 0x8e, 0xb7, 0xcc, 0xc9, 0x0d, 0xe7, 0x17,
        0x39, 0xcf, 0x2e, 0x22, 0xf6, 0x47, 0x25, 0xea, 0x4e, 0x59, 0xcf, 0x09, 0x75, 0x0e, 0x17,
        0xe8, 0x4e, 0xac,
    ];

    /// Malicious server signer that replays the real pinned certificate but produces
    /// forged handshake signatures (simulating a MITM without the private key).
    #[derive(Debug)]
    struct BogusSigningKey;

    #[derive(Debug)]
    struct BogusSigner;

    impl Signer for BogusSigner {
        fn sign(&self, _message: &[u8]) -> std::result::Result<Vec<u8>, rustls::Error> {
            Ok(vec![0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01])
        }

        fn scheme(&self) -> SignatureScheme {
            SignatureScheme::ECDSA_NISTP256_SHA256
        }
    }

    impl SigningKey for BogusSigningKey {
        fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
            if offered.contains(&SignatureScheme::ECDSA_NISTP256_SHA256) {
                Some(Box::new(BogusSigner))
            } else {
                None
            }
        }

        fn algorithm(&self) -> SignatureAlgorithm {
            SignatureAlgorithm::ECDSA
        }
    }

    #[derive(Debug)]
    struct StaticResolver(Arc<CertifiedKey>);

    impl ResolvesServerCert for StaticResolver {
        fn resolve(
            &self,
            _client_hello: rustls::server::ClientHello<'_>,
        ) -> Option<Arc<CertifiedKey>> {
            Some(Arc::clone(&self.0))
        }
    }

    fn build_server_config(
        version: &'static rustls::SupportedProtocolVersion,
        bogus_signature: bool,
    ) -> Arc<ServerConfig> {
        let provider = Arc::new(ring_provider());
        let cert = CertificateDer::from(TEST_SELF_SIGNED_CERT_DER.to_vec());
        let signing_key: Arc<dyn SigningKey> = if bogus_signature {
            Arc::new(BogusSigningKey)
        } else {
            let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                TEST_PRIVATE_KEY_PKCS8_DER.to_vec(),
            ));
            provider
                .key_provider
                .load_private_key(key)
                .expect("load test ECDSA key")
        };
        let certified = Arc::new(CertifiedKey::new(vec![cert], signing_key));
        let cfg = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[version])
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(StaticResolver(certified)));
        Arc::new(cfg)
    }

    fn run_in_memory_handshake(
        client_cfg: Arc<rustls::ClientConfig>,
        server_cfg: Arc<ServerConfig>,
        hostname: &str,
    ) -> std::result::Result<ProtocolVersion, rustls::Error> {
        let server_name = ServerName::try_from(hostname.to_string()).unwrap();
        let mut client = ClientConnection::new(client_cfg, server_name)?;
        let mut server = ServerConnection::new(server_cfg)?;
        let mut buf = Vec::new();

        for _ in 0..32 {
            if !client.is_handshaking() && !server.is_handshaking() {
                return Ok(client.protocol_version().unwrap());
            }

            if client.wants_write() {
                buf.clear();
                client.write_tls(&mut buf).unwrap();
                let mut slice = buf.as_slice();
                server.read_tls(&mut slice).unwrap();
                server.process_new_packets()?;
            }

            if server.wants_write() {
                buf.clear();
                server.write_tls(&mut buf).unwrap();
                let mut slice = buf.as_slice();
                client.read_tls(&mut slice).unwrap();
                client.process_new_packets()?;
            }
        }

        Err(rustls::Error::General("Handshake did not complete".into()))
    }

    #[test]
    fn test_fingerprint_from_hex() {
        let hex = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let fp = CertFingerprint::from_hex(hex).unwrap();
        assert_eq!(fp.to_hex(), hex);
    }

    #[test]
    fn test_fingerprint_from_certificate() {
        let cert_der = b"test certificate data";
        let fp = CertFingerprint::from_certificate(cert_der);
        assert_eq!(fp.as_bytes().len(), 32);
    }

    #[test]
    fn test_pin_store() {
        let mut store = CertPinStore::new();
        let fp = CertFingerprint::from_bytes([0u8; 32]);

        store.add_pin("server.example.com", fp.clone());

        assert!(store.has_pins("server.example.com"));
        assert!(!store.has_pins("other.example.com"));

        let pins = store.get_pins("server.example.com").unwrap();
        assert_eq!(pins.len(), 1);
        assert_eq!(pins[0], fp);
    }

    #[test]
    fn test_pin_store_verify() {
        let mut store = CertPinStore::new();
        let cert_der = b"test certificate";
        let fp = CertFingerprint::from_certificate(cert_der);

        store.add_pin("server.example.com", fp);

        assert!(store.verify("server.example.com", cert_der));
        assert!(!store.verify("server.example.com", b"wrong cert"));
        // Unpinned server allows any cert at the raw CertPinStore level
        assert!(store.verify("unpinned.example.com", b"any cert"));
    }

    #[test]
    fn test_pinning_verifier_tls12_and_tls13_handshake_signatures() {
        let fp = CertFingerprint::from_certificate(TEST_SELF_SIGNED_CERT_DER);
        let client_cfg = Arc::new(
            PinningConfigBuilder::new()
                .pin("pinned.example.com", fp)
                .allow_unpinned(false)
                .build(),
        );

        // Real private key: BOTH TLS 1.3 and TLS 1.2 handshakes succeed
        let v13 = run_in_memory_handshake(
            Arc::clone(&client_cfg),
            build_server_config(&rustls::version::TLS13, false),
            "pinned.example.com",
        )
        .expect("valid pinned TLS 1.3 handshake must succeed");
        assert_eq!(v13, ProtocolVersion::TLSv1_3);

        let v12 = run_in_memory_handshake(
            Arc::clone(&client_cfg),
            build_server_config(&rustls::version::TLS12, false),
            "pinned.example.com",
        )
        .expect("valid pinned TLS 1.2 handshake must succeed");
        assert_eq!(v12, ProtocolVersion::TLSv1_2);

        // Bogus handshake signature (MITM replaying pinned cert): TLS 1.3 MUST fail!
        let err13 = run_in_memory_handshake(
            Arc::clone(&client_cfg),
            build_server_config(&rustls::version::TLS13, true),
            "pinned.example.com",
        )
        .unwrap_err();
        assert!(
            matches!(err13, rustls::Error::InvalidCertificate(_)),
            "Expected InvalidCertificate (BadSignature) for bogus TLS 1.3 sig, got {:?}",
            err13
        );

        // Bogus handshake signature (MITM replaying pinned cert): TLS 1.2 MUST fail!
        let err12 = run_in_memory_handshake(
            Arc::clone(&client_cfg),
            build_server_config(&rustls::version::TLS12, true),
            "pinned.example.com",
        )
        .unwrap_err();
        assert!(
            matches!(err12, rustls::Error::InvalidCertificate(_)),
            "Expected InvalidCertificate (BadSignature) for bogus TLS 1.2 sig, got {:?}",
            err12
        );
    }

    #[test]
    fn test_pinning_verifier_unpinned_requires_valid_ca_or_fails_strict() {
        let cert = CertificateDer::from(TEST_SELF_SIGNED_CERT_DER);
        let server_name = ServerName::try_from("pinned.example.com").unwrap();
        // Inside the test certificate's validity window (2027-01-15)
        let now = UnixTime::since_unix_epoch(Duration::from_secs(1_800_000_000));

        // Permissive mode (allow_unpinned == true): self-signed cert NOT signed by a
        // trusted WebPKI root CA MUST be rejected!
        let permissive = PinningVerifier::permissive(CertPinStore::new());
        let err = permissive
            .verify_server_cert(&cert, &[], &server_name, &[], now)
            .unwrap_err();
        assert!(
            matches!(err, rustls::Error::InvalidCertificate(_)),
            "Expected WebPKI InvalidCertificate error for untrusted self-signed cert, got {:?}",
            err
        );

        // Also verify full TLS 1.3 handshake fails in permissive mode for untrusted self-signed cert
        let permissive_cfg = Arc::new(PinningConfigBuilder::new().allow_unpinned(true).build());
        let hs_err = run_in_memory_handshake(
            permissive_cfg,
            build_server_config(&rustls::version::TLS13, false),
            "pinned.example.com",
        )
        .unwrap_err();
        assert!(matches!(hs_err, rustls::Error::InvalidCertificate(_)));

        // Strict mode (allow_unpinned == false): unpinned server MUST fail
        let strict = PinningVerifier::strict(CertPinStore::new());
        assert!(strict
            .verify_server_cert(&cert, &[], &server_name, &[], now)
            .is_err());

        // Strict mode WITH matching pin: succeeds
        let mut store = CertPinStore::new();
        store.add_pin(
            "pinned.example.com",
            CertFingerprint::from_certificate(TEST_SELF_SIGNED_CERT_DER),
        );
        let pinned_verifier = PinningVerifier::strict(store);
        assert!(pinned_verifier
            .verify_server_cert(&cert, &[], &server_name, &[], now)
            .is_ok());

        // Strict mode WITH wrong cert for pinned server: fails
        let wrong_cert = CertificateDer::from(&b"not-the-pinned-cert"[..]);
        assert!(pinned_verifier
            .verify_server_cert(&wrong_cert, &[], &server_name, &[], now)
            .is_err());
    }
}
