//! TLS inside COTP data frames, as s7commplus `connection.py` and `_tls.py` drive it:
//! the TLS records travel as the payload of COTP data TPDUs, while TPKT and COTP stay
//! in the clear.

use crate::error::{Detail, Error, Result};
use crate::transport::IsoConnection;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{WebPkiServerVerifier, verify_server_name};
use rustls::crypto::{CryptoProvider, ring, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::ParsedCertificate;
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, RootCertStore, SignatureScheme,
};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::Arc;

/// How to set up TLS.
///
/// The connection needs a way to know the PLC: `ca`, `certificate_sha256` or both. Without
/// either it is refused, unless `accept_any_certificate` is set.
///
/// ```
/// use s7commplus::tls::TlsOptions;
///
/// let options = TlsOptions::new().ca("plc-ca.pem");
/// ```
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct TlsOptions {
    /// A PEM file of CA certificates that must sign the PLC's certificate. The host
    /// name (or address) must then match it too.
    pub ca: Option<PathBuf>,
    /// The SHA-256 of the PLC certificate the connection must present. Unlike `ca`
    /// this pins the exact certificate, which suits a self-signed PLC certificate.
    pub certificate_sha256: Option<[u8; 32]>,
    /// Accept whatever certificate the PLC presents when neither `ca` nor
    /// `certificate_sha256` is set. The session is then encrypted, but anyone between the
    /// client and the PLC can take the PLC's place. Meant for a first connection, to read
    /// the certificate to pin with [`Client::peer_certificate_sha256`](crate::Client::peer_certificate_sha256).
    pub accept_any_certificate: bool,
    /// A client certificate chain and its key, both PEM.
    pub client_certificate: Option<(PathBuf, PathBuf)>,
    /// Append the session's TLS secrets to the file that the `SSLKEYLOGFILE`
    /// environment variable names, in the NSS key log format, so that Wireshark can
    /// decrypt a capture. Off by default; without the variable it does nothing. Anyone
    /// with that file can read the session, including its password legitimation.
    pub key_log: bool,
}

impl TlsOptions {
    /// The default options; set at least one of the ways to know the PLC.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets [`ca`](Self::ca), a PEM file.
    pub fn ca(mut self, path: impl Into<PathBuf>) -> Self {
        self.ca = Some(path.into());
        self
    }

    /// Sets [`certificate_sha256`](Self::certificate_sha256).
    pub fn certificate_sha256(mut self, pin: [u8; 32]) -> Self {
        self.certificate_sha256 = Some(pin);
        self
    }

    /// Sets [`accept_any_certificate`](Self::accept_any_certificate).
    pub fn accept_any_certificate(mut self, accept: bool) -> Self {
        self.accept_any_certificate = accept;
        self
    }

    /// Sets [`client_certificate`](Self::client_certificate): the chain and its key, both
    /// PEM files.
    pub fn client_certificate(
        mut self,
        chain: impl Into<PathBuf>,
        key: impl Into<PathBuf>,
    ) -> Self {
        self.client_certificate = Some((chain.into(), key.into()));
        self
    }

    /// Sets [`key_log`](Self::key_log).
    pub fn key_log(mut self, log: bool) -> Self {
        self.key_log = log;
        self
    }

    /// Refuses options that leave the PLC's certificate unchecked without saying so.
    pub(crate) fn check(&self) -> Result<()> {
        if self.ca.is_none() && self.certificate_sha256.is_none() && !self.accept_any_certificate {
            return Err(Error::Tls(
                "nothing to check the PLC's certificate with: set TlsOptions::ca or \
                 certificate_sha256, or accept_any_certificate"
                    .into(),
            ));
        }
        Ok(())
    }
}

/// The exporter label and length of the OMS secret.
const OMS_EXPORTER_LABEL: &[u8] = b"EXPERIMENTAL_OMS";

#[allow(deprecated)] // ring stays the provider: it builds everywhere without cmake
fn provider() -> CryptoProvider {
    let mut provider = ring::default_provider();
    // Siemens PLCs reset the connection on groups they do not know; X25519 is the one
    // an S7-1500 negotiates (s7commplus `_tls.py`).
    provider.kx_groups = vec![ring::kx_group::X25519];
    provider
}

/// Accepts the PLC's certificate as s7commplus does without a CA, checking only the
/// handshake signature and, when given, the pinned SHA-256.
#[derive(Debug)]
struct PinnedOrAny {
    pin: Option<[u8; 32]>,
    provider: CryptoProvider,
}

impl ServerCertVerifier for PinnedOrAny {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        if let Some(pin) = self.pin {
            let observed: [u8; 32] = Sha256::digest(end_entity.as_ref()).into();
            if observed != pin {
                return Err(rustls::Error::General(format!(
                    "PLC TLS certificate does not match the pinned fingerprint (got {})",
                    hex(&observed)
                )));
            }
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Verifies against the given CAs, and also accepts a certificate that is itself one
/// of them: the self-signed certificate of a PLC (or the emulator) is a CA certificate
/// that webpki would reject as `CaUsedAsEndEntity`, where OpenSSL trusts it directly.
#[derive(Debug)]
struct CaOrListed {
    inner: Arc<dyn ServerCertVerifier>,
    listed: Vec<CertificateDer<'static>>,
}

impl ServerCertVerifier for CaOrListed {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        match self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        ) {
            Err(_)
                if self
                    .listed
                    .iter()
                    .any(|c| c.as_ref() == end_entity.as_ref()) =>
            {
                // webpki stops at the CA certificate before it compares the names.
                verify_server_name(&ParsedCertificate::try_from(end_entity)?, server_name)?;
                Ok(ServerCertVerified::assertion())
            }
            other => other,
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

fn tls_error(e: impl std::error::Error + Send + Sync + 'static) -> Error {
    Error::Tls(Detail::caused_by(e))
}

fn config(options: &TlsOptions) -> Result<ClientConfig> {
    options.check()?;
    let provider = provider();
    let builder = ClientConfig::builder_with_provider(Arc::new(provider.clone()))
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(tls_error)?;
    let builder = match &options.ca {
        Some(path) => {
            let listed = CertificateDer::pem_file_iter(path)
                .map_err(tls_error)?
                .collect::<std::result::Result<Vec<_>, _>>()
                .map_err(tls_error)?;
            let mut roots = RootCertStore::empty();
            for cert in &listed {
                roots.add(cert.clone()).map_err(tls_error)?;
            }
            let inner =
                WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::new(provider))
                    .build()
                    .map_err(tls_error)?;
            builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(CaOrListed { inner, listed }))
        }
        None => builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinnedOrAny {
                pin: options.certificate_sha256,
                provider,
            })),
    };
    let mut config = match &options.client_certificate {
        Some((cert, key)) => {
            let chain = CertificateDer::pem_file_iter(cert)
                .map_err(tls_error)?
                .collect::<std::result::Result<Vec<_>, _>>()
                .map_err(tls_error)?;
            let key = PrivateKeyDer::from_pem_file(key).map_err(tls_error)?;
            builder
                .with_client_auth_cert(chain, key)
                .map_err(tls_error)?
        }
        None => builder.with_no_client_auth(),
    };
    config.resumption = rustls::client::Resumption::disabled();
    if options.key_log {
        config.key_log = Arc::new(rustls::KeyLogFile::new());
    }
    Ok(config)
}

/// A TLS session whose records travel in COTP data TPDUs.
pub struct TlsChannel {
    connection: ClientConnection,
}

impl TlsChannel {
    /// Runs the handshake over `iso`.
    pub fn handshake(iso: &mut IsoConnection, host: &str, options: &TlsOptions) -> Result<Self> {
        let name = ServerName::try_from(host.to_string()).map_err(tls_error)?;
        let mut connection =
            ClientConnection::new(Arc::new(config(options)?), name).map_err(tls_error)?;
        while connection.is_handshaking() {
            if connection.wants_write() {
                flush(&mut connection, iso)?;
            } else if connection.wants_read() {
                feed(&mut connection, iso)?;
            }
        }
        flush(&mut connection, iso)?;
        if let (Some(pin), Some(certs)) =
            (options.certificate_sha256, connection.peer_certificates())
        {
            // Checked by the verifier without a CA; with a CA, check the pin here too.
            let observed: [u8; 32] = Sha256::digest(certs[0].as_ref()).into();
            if observed != pin {
                return Err(Error::Tls(
                    "PLC TLS certificate does not match the pinned fingerprint".into(),
                ));
            }
        }
        Ok(TlsChannel { connection })
    }

    /// The OMS exporter secret the new legitimation needs, on a TLS 1.3 session.
    pub fn oms_secret(&self) -> Option<[u8; 32]> {
        if self.connection.protocol_version() != Some(rustls::ProtocolVersion::TLSv1_3) {
            return None;
        }
        self.connection
            .export_keying_material([0u8; 32], OMS_EXPORTER_LABEL, Some(&[]))
            .ok()
    }

    /// The SHA-256 of the PLC's certificate.
    pub fn peer_certificate_sha256(&self) -> Option<[u8; 32]> {
        let certs = self.connection.peer_certificates()?;
        Some(Sha256::digest(certs.first()?.as_ref()).into())
    }

    /// Encrypts and sends application data.
    pub fn send(&mut self, iso: &mut IsoConnection, data: &[u8]) -> Result<()> {
        self.connection.writer().write_all(data)?;
        flush(&mut self.connection, iso)
    }

    /// Whether decrypted bytes are waiting to be read.
    pub fn has_plaintext(&mut self) -> bool {
        self.connection
            .process_new_packets()
            .map(|state| state.plaintext_bytes_to_read() > 0)
            .unwrap_or(false)
    }

    /// Reads one COTP data TPDU, which need not complete a TLS record or hold application data.
    pub fn read_records(&mut self, iso: &mut IsoConnection) -> Result<()> {
        feed(&mut self.connection, iso)
    }

    /// Receives the next piece of application data.
    pub fn receive(&mut self, iso: &mut IsoConnection) -> Result<Vec<u8>> {
        loop {
            let mut buffer = vec![0u8; 65536];
            match self.connection.reader().read(&mut buffer) {
                Ok(0) => {
                    return Err(Error::Io(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "the PLC closed the TLS session",
                    )));
                }
                Ok(n) => {
                    buffer.truncate(n);
                    return Ok(buffer);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    feed(&mut self.connection, iso)?
                }
                Err(e) => return Err(Error::Io(e)),
            }
        }
    }
}

fn flush(connection: &mut ClientConnection, iso: &mut IsoConnection) -> Result<()> {
    let mut out = Vec::new();
    while connection.wants_write() {
        connection.write_tls(&mut out)?;
    }
    // A TPKT holds at most 65531 bytes of COTP data.
    for chunk in out.chunks(65000) {
        iso.send(chunk)?;
    }
    Ok(())
}

fn feed(connection: &mut ClientConnection, iso: &mut IsoConnection) -> Result<()> {
    let data = iso.receive()?;
    let mut slice = data.as_slice();
    while !slice.is_empty() {
        connection.read_tls(&mut slice)?;
        if let Err(e) = connection.process_new_packets() {
            // Send the alert before failing.
            let _ = flush(connection, iso);
            return Err(tls_error(e));
        }
    }
    Ok(())
}
