//! How a driver decides to trust the API it is about to talk to.
//!
//! Every hypervisor the agent drives has the same problem: the API it serves
//! is on the machine the agent is installed on, and it presents a certificate
//! no public root store has ever heard of. Proxmox issues one from the
//! cluster's own CA; Incus generates a self-signed pair on first start. The
//! answer in both cases is the same, so it lives here rather than once per
//! driver:
//!
//! 1. a pinned SHA-256 fingerprint, which is what both products display and
//!    the strongest option available — it cannot be forged by anyone who
//!    merely controls a certificate authority;
//! 2. a certificate file the API must chain to, which is what a node with a
//!    cluster CA already has on disk;
//! 3. the system root store, for an API given a publicly issued certificate.
//!
//! Turning verification off is possible and says so loudly in the log, every
//! time the agent starts.

use std::sync::Arc;

use anyhow::{Context as _, bail};
use rustls_pki_types::pem::PemObject as _;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};

/// What an API has to prove before the agent will talk to it.
pub struct Trust<'a> {
    /// Accepts any certificate at all. Only for a throwaway lab.
    pub insecure: bool,
    /// SHA-256 of the server certificate, hex, lower case and without
    /// separators. Checked instead of any chain when set.
    pub fingerprint: &'a str,
    /// PEM bundle the server certificate must chain to. Ignored when the file
    /// does not exist, since the default points at a file only some
    /// hypervisors create.
    pub ca_file: &'a str,
    /// Configuration prefix named in error messages, so an operator is told
    /// which setting to change.
    pub settings: &'a str,
}

/// A certificate and key the agent presents to prove who it is.
///
/// Incus authenticates its clients this way: there are no passwords and no
/// tokens, only certificates the daemon has been told to trust.
pub struct Identity {
    pub certificates: Vec<CertificateDer<'static>>,
    pub key: PrivateKeyDer<'static>,
}

impl Identity {
    /// Reads a PEM certificate and its key from disk.
    ///
    /// Unused in a build whose only driver talks to a hypervisor that
    /// authenticates some other way — a Proxmox node takes a token — which is
    /// most of them, and why this is not an error.
    #[allow(dead_code)]
    pub fn load(certificate: &str, key: &str) -> anyhow::Result<Self> {
        let certificates: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(certificate)
            .with_context(|| format!("unable to read the client certificate {certificate}"))?
            .collect::<Result<_, _>>()
            .with_context(|| format!("unable to parse the client certificate {certificate}"))?;
        if certificates.is_empty() {
            bail!("the client certificate {certificate} holds no certificate");
        }
        let key = PrivateKeyDer::from_pem_file(key).with_context(|| format!("unable to read the client key {key}"))?;
        Ok(Self { certificates, key })
    }
}

/// Builds the TLS configuration a [`Trust`] describes.
///
/// `ring` is deprecated upstream for lacking post-quantum key exchanges. That
/// does not matter for a connection to loopback or to a peer on the same
/// management network, and it keeps the binary small and free of a C
/// toolchain at build time, as in Photon Daemon.
#[allow(deprecated)]
pub fn client_config(trust: &Trust, identity: Option<Identity>) -> anyhow::Result<rustls::ClientConfig> {
    crate::utils::init_crypto();
    let provider = rustls::crypto::CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| Arc::new(rustls::crypto::ring::default_provider()));
    let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .context("unable to select TLS protocol versions")?;

    // Each branch ends the same way: with the client's own certificate when
    // the hypervisor authenticates that way, without it otherwise.
    let finish = |builder: rustls::ConfigBuilder<rustls::ClientConfig, rustls::client::WantsClientCert>| match identity
    {
        Some(id) => {
            builder.with_client_auth_cert(id.certificates, id.key).context("unable to use the client certificate")
        }
        None => Ok(builder.with_no_client_auth()),
    };

    if trust.insecure {
        tracing::warn!(
            "{}.insecure is set: the API certificate is not checked at all, which leaves the connection open to \
             interception",
            trust.settings
        );
        return finish(
            builder.dangerous().with_custom_certificate_verifier(Arc::new(verifier::AcceptAny::new(provider))),
        );
    }

    if !trust.fingerprint.is_empty() {
        let mut expected = [0u8; 32];
        hex::decode_to_slice(trust.fingerprint, &mut expected)
            .with_context(|| format!("{}.fingerprint is not a 32 byte hexadecimal digest", trust.settings))?;
        tracing::debug!("pinning the hypervisor API certificate to its fingerprint");
        return finish(
            builder.dangerous().with_custom_certificate_verifier(Arc::new(verifier::Pinned::new(expected, provider))),
        );
    }

    let mut roots = rustls::RootCertStore::empty();
    let ca = std::path::Path::new(trust.ca_file);
    if !trust.ca_file.is_empty() && ca.exists() {
        let mut added = 0usize;
        for cert in CertificateDer::pem_file_iter(ca)
            .with_context(|| format!("unable to read the hypervisor CA bundle {}", ca.display()))?
        {
            let cert = cert.with_context(|| format!("unable to parse the hypervisor CA bundle {}", ca.display()))?;
            roots.add(cert).context("unable to trust a certificate of the hypervisor CA bundle")?;
            added += 1;
        }
        if added == 0 {
            bail!("the hypervisor CA bundle {} holds no certificate", ca.display());
        }
        tracing::debug!(path = %ca.display(), certificates = added, "trusting the hypervisor CA bundle");
    } else {
        // No local certificate to be found: fall back to the system store,
        // which is right for an API given a publicly issued certificate.
        let native = rustls_native_certs::load_native_certs();
        for cert in native.certs {
            let _ = roots.add(cert);
        }
        if roots.is_empty() {
            bail!(
                "no certificate authority is available to check the hypervisor API: {} does not exist and the \
                 system trust store is empty. Set {}.ca_file or {}.fingerprint.",
                ca.display(),
                trust.settings,
                trust.settings
            );
        }
    }
    finish(builder.with_root_certificates(roots))
}

/// Certificate verifiers for the two cases a public root store cannot cover.
mod verifier {
    use std::sync::Arc;

    use rustls::DigitallySignedStruct;
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
    use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
    use sha2::{Digest, Sha256};

    /// Accepts a certificate only when its SHA-256 digest matches.
    ///
    /// This is what both Proxmox and Incus display to identify a server. It
    /// is stronger than a chain check for a certificate that is self signed:
    /// the digest cannot be forged by anyone who merely controls a
    /// certificate authority.
    #[derive(Debug)]
    pub struct Pinned {
        expected: [u8; 32],
        provider: Arc<CryptoProvider>,
    }

    impl Pinned {
        pub fn new(expected: [u8; 32], provider: Arc<CryptoProvider>) -> Self {
            Self { expected, provider }
        }
    }

    impl ServerCertVerifier for Pinned {
        fn verify_server_cert(
            &self,
            end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            let digest = Sha256::digest(end_entity.as_ref());
            // Constant time: the digest is public, but there is no reason to
            // leak where a mismatch starts either.
            let same = digest.iter().zip(self.expected.iter()).fold(0u8, |a, (x, y)| a | (x ^ y)) == 0;
            if same {
                Ok(ServerCertVerified::assertion())
            } else {
                Err(rustls::Error::General(format!(
                    "the hypervisor API certificate does not match the pinned fingerprint (got {})",
                    hex::encode(digest)
                )))
            }
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            self.provider.signature_verification_algorithms.supported_schemes()
        }
    }

    /// Accepts anything. Only reachable through an `insecure` setting, which
    /// logs a warning on every start.
    #[derive(Debug)]
    pub struct AcceptAny {
        provider: Arc<CryptoProvider>,
    }

    impl AcceptAny {
        pub fn new(provider: Arc<CryptoProvider>) -> Self {
            Self { provider }
        }
    }

    impl ServerCertVerifier for AcceptAny {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            Ok(ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            self.provider.signature_verification_algorithms.supported_schemes()
        }
    }
}

/// Opens a TLS connection to `host:port` with the given configuration.
///
/// Used for the console sockets of the hypervisors that serve one over TLS,
/// which are opened by hand rather than through an HTTP client. A bare address
/// is a perfectly ordinary endpoint for a hypervisor API, so it is accepted as
/// a server name rather than refused.
///
/// Not every driver needs it: libvirt and Virtualizor both hand out a bare
/// port that speaks VNC, and the agent dials that with no TLS of its own.
#[cfg(any(feature = "proxmox", feature = "incus"))]
pub async fn connect(
    config: Arc<rustls::ClientConfig>,
    host: &str,
    port: u16,
) -> std::io::Result<tokio_rustls::client::TlsStream<tokio::net::TcpStream>> {
    let name = rustls_pki_types::ServerName::try_from(host.to_string())
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, format!("invalid server name: {e}")))?;
    let tcp = tokio::net::TcpStream::connect((host, port)).await?;
    tcp.set_nodelay(true)?;
    tokio_rustls::TlsConnector::from(config).connect(name, tcp).await
}
