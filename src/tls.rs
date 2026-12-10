//! TLS for what the server connects to: the SMTP server, and over HTTPS
//! the alert webhook, a monitor's events endpoint, event URLs and the
//! breached-password range API.
//! Trust is the bundled public roots, the host's own store (where
//! `SSL_CERT_FILE` points, if set), and the PEM file `NODE_EXTRA_CA_CERTS`
//! names: where a deployment adds a private CA.
//!
//! The database's client does its own TLS, as DATABASE_URL's `tls`
//! settings say (src/db.rs).
//!
//! A certificate is checked by rustls, and then, where rustls refuses one,
//! accepted in the two cases OpenSSL's rules accept it: a trusted
//! self-signed root sent as the server's own certificate, even one marked as
//! a CA, which is how a self-signed certificate is commonly made and pinned;
//! and a host name in the subject's common name when the
//! certificate names no DNS names. A CA-issued certificate marked as a CA is
//! still refused.

use std::sync::{Arc, OnceLock};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::ParsedCertificate;
use rustls::{CertificateError, ClientConfig, DigitallySignedStruct, Error as TlsError, RootCertStore, SignatureScheme};

use crate::x509;

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn roots() -> Arc<RootCertStore> {
    static ROOTS: OnceLock<Arc<RootCertStore>> = OnceLock::new();
    ROOTS
        .get_or_init(|| {
            let mut roots = RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            for cert in rustls_native_certs::load_native_certs().certs {
                let _ = roots.add(cert);
            }
            if let Some(path) = std::env::var_os("NODE_EXTRA_CA_CERTS").filter(|p| !p.is_empty()) {
                for cert in std::fs::read(path).iter().flat_map(|pem| CertificateDer::pem_slice_iter(pem)).flatten() {
                    let _ = roots.add(cert);
                }
            }
            Arc::new(roots)
        })
        .clone()
}

pub fn client_config() -> ClientConfig {
    static CONFIG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    let shared = CONFIG.get_or_init(|| {
        let verifier = Checked::new(roots()).expect("a verifier for the roots");
        Arc::new(
            ClientConfig::builder_with_provider(provider())
                .with_safe_default_protocol_versions()
                .expect("the default TLS versions")
                .dangerous()
                .with_custom_certificate_verifier(verifier)
                .with_no_client_auth(),
        )
    });
    (**shared).clone()
}

/// rustls's checks, then OpenSSL's two acceptances. rustls checks the name
/// last, so a name error comes only from a chain that passed.
#[derive(Debug)]
struct Checked {
    webpki: Arc<WebPkiServerVerifier>,
    roots: Arc<RootCertStore>,
}

impl Checked {
    fn new(roots: Arc<RootCertStore>) -> Result<Arc<Self>, BoxError> {
        let webpki = WebPkiServerVerifier::builder_with_provider(roots.clone(), provider()).build()?;
        Ok(Arc::new(Checked { webpki, roots }))
    }

    /// The common name stands in for DNS names the certificate lacks; never
    /// for an IP address.
    fn common_name_matches(cert: &x509::Cert, server: &ServerName<'_>) -> bool {
        match server {
            ServerName::DnsName(host) => !cert.has_dns_names && cert.common_names.iter().any(|cn| x509::name_matches(cn, host.as_ref())),
            _ => false,
        }
    }

    /// A self-signed certificate that is itself one of the roots.
    fn pinned(&self, end_entity: &CertificateDer<'_>, server: &ServerName<'_>, now: UnixTime) -> Result<(), TlsError> {
        let refused = || TlsError::InvalidCertificate(CertificateError::UnknownIssuer);
        let cert = x509::parse(end_entity).ok_or_else(refused)?;
        let trusted = cert.issuer == cert.subject && self.roots.roots.iter().any(|root| root.subject.as_ref() == cert.subject && root.subject_public_key_info.as_ref() == cert.spki);
        if !trusted {
            return Err(refused());
        }
        let now = i64::try_from(now.as_secs()).unwrap_or(i64::MAX);
        if now < cert.not_before {
            return Err(TlsError::InvalidCertificate(CertificateError::NotValidYet));
        }
        if now > cert.not_after {
            return Err(TlsError::InvalidCertificate(CertificateError::Expired));
        }
        if rustls::client::verify_server_name(&ParsedCertificate::try_from(end_entity)?, server).is_err() && !Self::common_name_matches(&cert, server) {
            return Err(TlsError::InvalidCertificate(CertificateError::NotValidForName));
        }
        Ok(())
    }
}

impl ServerCertVerifier for Checked {
    fn verify_server_cert(&self, end_entity: &CertificateDer<'_>, intermediates: &[CertificateDer<'_>], server: &ServerName<'_>, ocsp: &[u8], now: UnixTime) -> Result<ServerCertVerified, TlsError> {
        match self.webpki.verify_server_cert(end_entity, intermediates, server, ocsp, now) {
            Err(TlsError::InvalidCertificate(CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. }))
                if x509::parse(end_entity).is_some_and(|cert| Self::common_name_matches(&cert, server)) =>
            {
                Ok(ServerCertVerified::assertion())
            }
            Err(refused) => self.pinned(end_entity, server, now).map(|()| ServerCertVerified::assertion()).map_err(|_| refused),
            verified => verified,
        }
    }

    fn verify_tls12_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, TlsError> {
        self.webpki.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, TlsError> {
        self.webpki.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.webpki.supported_verify_schemes()
    }
}
