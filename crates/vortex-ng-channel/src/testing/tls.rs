//! A TLS server's certificate for tests, and the roots that do and do not trust it.

use std::sync::Arc;

use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::crypto::ring;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio_rustls::rustls::{RootCertStore, ServerConfig};

/// The certificate authority that issued [`acceptor`]'s certificate (for `irc.test` and 127.0.0.1).
/// A fixture: its key was thrown away, and the server's key below protects nothing.
const TEST_CA: &[u8] = include_bytes!("../testdata/ca.der");
/// An authority that issued nothing here.
const OTHER_CA: &[u8] = include_bytes!("../testdata/other-ca.der");
const SERVER_CERT: &[u8] = include_bytes!("../testdata/server.der");
const SERVER_KEY: &[u8] = include_bytes!("../testdata/server.key.der");

/// Roots of one certificate authority, from its DER certificate.
pub fn roots_from_der(der: &[u8]) -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from_slice(der).into_owned())
        .unwrap_or_else(|e| panic!("CA certificate: {e}"));
    roots
}

/// Roots that trust [`acceptor`]'s certificate.
pub fn test_roots() -> RootCertStore {
    roots_from_der(TEST_CA)
}

/// Roots that do not.
pub fn other_roots() -> RootCertStore {
    roots_from_der(OTHER_CA)
}

/// The server's side of TLS, as `irc.test` and 127.0.0.1.
pub fn acceptor() -> TlsAcceptor {
    let key = PrivateKeyDer::try_from(SERVER_KEY.to_vec()).unwrap_or_else(|e| panic!("key: {e}"));
    let config = ServerConfig::builder_with_provider(Arc::new(ring::default_provider()))
        .with_safe_default_protocol_versions()
        .and_then(|builder| {
            builder.with_no_client_auth().with_single_cert(
                vec![CertificateDer::from_slice(SERVER_CERT).into_owned()],
                key,
            )
        })
        .unwrap_or_else(|e| panic!("TLS: {e}"));
    TlsAcceptor::from(Arc::new(config))
}
