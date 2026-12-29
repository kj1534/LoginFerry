//! rcgen signed CSR/CA and rustls WebPKI verification; no custom TLS verifier.
use crate::{Error, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use rcgen::{
    BasicConstraints, CertificateParams, CertificateSigningRequestParams, DnType,
    ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose, PublicKeyData,
    SubjectPublicKeyInfo,
};
use ring::rand::{SecureRandom, SystemRandom};
use rustls::{
    client::{danger::ServerCertVerifier, Resumption, WebPkiServerVerifier},
    pki_types::{
        CertificateDer, CertificateSigningRequestDer, PrivateKeyDer, PrivatePkcs8KeyDer,
        ServerName, UnixTime,
    },
    server::{NoServerSessionStorage, WebPkiClientVerifier},
    ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    sync::Arc,
    time::{Duration, Instant},
};
use time::{Duration as CertDuration, OffsetDateTime};
use zeroize::{Zeroize, Zeroizing};

// The existing acct workspace uses ring. TLS 1.3 with ring's audited
// classical cryptography is interoperable on all current release targets.
// The provider API in current rustls is marked deprecated for lack of PQ KEM;
// this phase does not claim post-quantum protection.
#[allow(deprecated)]
fn crypto_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}
const SERVER_NAME: &str = "loginferry-peer.invalid";
const ALPN: &[u8] = b"loginferry-peer/1";
const MAX_CERT: usize = 8192;
const IO_BUDGET: Duration = Duration::from_secs(8);
const CONNECT_BUDGET: Duration = Duration::from_secs(3);

pub(crate) fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
pub(crate) fn random_id() -> Result<String> {
    let mut bytes = Zeroizing::new([0; 32]);
    SystemRandom::new()
        .fill(bytes.as_mut())
        .map_err(|_| Error::Tls)?;
    use std::fmt::Write as _;
    let mut hex = String::with_capacity(64);
    for b in bytes.iter() {
        write!(&mut hex, "{b:02x}").map_err(|_| Error::Tls)?;
    }
    Ok(hex)
}
fn encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}
fn decode(s: &str) -> Result<Vec<u8>> {
    if s.is_empty() || s.len() > MAX_CERT * 2 {
        return Err(Error::Tls);
    }
    let out = URL_SAFE_NO_PAD.decode(s).map_err(|_| Error::Tls)?;
    if out.len() > MAX_CERT {
        return Err(Error::Tls);
    }
    Ok(out)
}
fn key_from(s: &str) -> Result<KeyPair> {
    let bytes = Zeroizing::new(decode(s)?);
    let der = PrivatePkcs8KeyDer::from(bytes.as_slice());
    KeyPair::from_pkcs8_der_and_sign_algo(&der, &rcgen::PKCS_ECDSA_P256_SHA256)
        .map_err(|_| Error::Tls)
}
fn rustls_key(s: &str) -> Result<PrivateKeyDer<'static>> {
    Ok(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(decode(s)?)))
}
fn cert(s: &str) -> Result<CertificateDer<'static>> {
    Ok(CertificateDer::from(decode(s)?))
}
pub(crate) fn cert_fingerprint(s: &str) -> Result<String> {
    Ok(digest(cert(s)?.as_ref()))
}
fn roots(s: &str) -> Result<RootCertStore> {
    let mut roots = RootCertStore::empty();
    roots.add(cert(s)?).map_err(|_| Error::Tls)?;
    Ok(roots)
}
fn params(name: &str, san: Vec<String>, years: i64) -> Result<CertificateParams> {
    let now = OffsetDateTime::now_utc();
    let mut p = CertificateParams::new(san).map_err(|_| Error::Tls)?;
    p.not_before = now - CertDuration::days(1);
    p.not_after = now + CertDuration::days(years * 365);
    p.distinguished_name = rcgen::DistinguishedName::new();
    p.distinguished_name.push(DnType::CommonName, name);
    Ok(p)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HostKeys {
    pub ca_cert: String,
    ca_key: String,
    server_cert: String,
    server_key: String,
}
impl Drop for HostKeys {
    fn drop(&mut self) {
        self.ca_key.zeroize();
        self.server_key.zeroize();
    }
}
impl HostKeys {
    pub fn generate(host_id: &str) -> Result<Self> {
        let ca_key =
            KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).map_err(|_| Error::Tls)?;
        let server_key =
            KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).map_err(|_| Error::Tls)?;
        let mut ca = params(host_id, vec![], 10)?;
        ca.is_ca = IsCa::Ca(BasicConstraints::Constrained(0)); // no subordinate CA issuance
        ca.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca_cert = ca.self_signed(&ca_key).map_err(|_| Error::Tls)?;
        let issuer = Issuer::from_params(&ca, &ca_key);
        let mut server = params(SERVER_NAME, vec![SERVER_NAME.into()], 5)?;
        server.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        server.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let server_cert = server
            .signed_by(&server_key, &issuer)
            .map_err(|_| Error::Tls)?;
        Ok(Self {
            ca_cert: encode(ca_cert.der().as_ref()),
            ca_key: encode(Zeroizing::new(ca_key.serialize_der()).as_slice()),
            server_cert: encode(server_cert.der().as_ref()),
            server_key: encode(Zeroizing::new(server_key.serialize_der()).as_slice()),
        })
    }
    pub fn config(&self) -> Result<Arc<ServerConfig>> {
        let provider = Arc::new(crypto_provider());
        let verifier = WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots(&self.ca_cert)?),
            provider.clone(),
        )
        // No client cert only for one-time authenticated enrollment.
        // Application protocol rejects all non-enrollment requests without mTLS.
        .allow_unauthenticated()
        .build()
        .map_err(|_| Error::Tls)?;
        let mut cfg = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|_| Error::Tls)?
            .with_client_cert_verifier(verifier)
            .with_single_cert(
                vec![cert(&self.server_cert)?],
                rustls_key(&self.server_key)?,
            )
            .map_err(|_| Error::Tls)?;
        cfg.alpn_protocols = vec![ALPN.to_vec()];
        // Every request authenticates a new handshake. No PSK/session reuse.
        cfg.session_storage = Arc::new(NoServerSessionStorage {});
        cfg.send_tls13_tickets = 0;
        Ok(Arc::new(cfg))
    }
    /// Sign an authorized, domain-separated local enrollment proof. Only
    /// the public TLS trust anchor, server certificate and signature leave
    /// the existing private Host state.
    pub(crate) fn sign_host_proof(&self, payload: &[u8]) -> Result<(String, String, String)> {
        let random = SystemRandom::new();
        let key = Zeroizing::new(decode(&self.server_key)?);
        let signer = ring::signature::EcdsaKeyPair::from_pkcs8(
            &ring::signature::ECDSA_P256_SHA256_ASN1_SIGNING,
            &key,
            &random,
        )
        .map_err(|_| Error::Tls)?;
        let signature = signer.sign(&random, payload).map_err(|_| Error::Tls)?;
        Ok((
            self.ca_cert.clone(),
            self.server_cert.clone(),
            encode(signature.as_ref()),
        ))
    }

    pub fn sign_client(&self, device_id: &str, request: &str) -> Result<String> {
        let der = CertificateSigningRequestDer::from(decode(request)?);
        let mut csr =
            CertificateSigningRequestParams::from_der(&der).map_err(|_| Error::InvalidRequest)?;
        // Do not honor ANY caller-controlled CSR extensions, names, CA flags
        // or validity. The CSR supplies only its signature-verified public key.
        csr.params = params(device_id, vec![], 2)?;
        csr.params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        csr.params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let ca_cert = cert(&self.ca_cert)?;
        let issuer =
            Issuer::from_ca_cert_der(&ca_cert, key_from(&self.ca_key)?).map_err(|_| Error::Tls)?;
        Ok(encode(
            csr.signed_by(&issuer)
                .map_err(|_| Error::Tls)?
                .der()
                .as_ref(),
        ))
    }
}
/// Verify the signed proof with the same pinned CA/server name and actual
/// serverAuth validation used for TLS. Parse the verified P-256 SPKI with
/// rcgen's X.509 parser, then use ring's ECDSA verifier.
pub(crate) fn verify_host_proof(
    ca: &str,
    server_certificate: &str,
    payload: &[u8],
    signature: &str,
) -> Result<()> {
    let server = cert(server_certificate)?;
    let verifier = WebPkiServerVerifier::builder_with_provider(
        Arc::new(roots(ca)?),
        Arc::new(crypto_provider()),
    )
    .build()
    .map_err(|_| Error::Tls)?;
    verifier
        .verify_server_cert(
            &server,
            &[],
            &ServerName::try_from(SERVER_NAME).map_err(|_| Error::Tls)?,
            &[],
            UnixTime::now(),
        )
        .map_err(|_| Error::Tls)?;
    let parsed = rustls::server::ParsedCertificate::try_from(&server).map_err(|_| Error::Tls)?;
    let spki = parsed.subject_public_key_info();
    let public = SubjectPublicKeyInfo::from_der(spki.as_ref()).map_err(|_| Error::Tls)?;
    if public.algorithm() != &rcgen::PKCS_ECDSA_P256_SHA256 || public.der_bytes().len() != 65 {
        return Err(Error::Tls);
    }
    let sig = decode(signature)?;
    if sig.len() > 80 {
        return Err(Error::Tls);
    }
    ring::signature::UnparsedPublicKey::new(
        &ring::signature::ECDSA_P256_SHA256_ASN1,
        public.der_bytes(),
    )
    .verify(payload, &sig)
    .map_err(|_| Error::Tls)
}

/// Use the same audited verifier as the server's actual mTLS handshake.
/// A public recovery artifact with a matching digest is not sufficient if
/// the client certificate is expired, malformed or signed by another CA.
pub(crate) fn verify_client_certificate(ca: &str, certificate: &str) -> Result<()> {
    let verifier = WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots(ca)?),
        Arc::new(crypto_provider()),
    )
    .build()
    .map_err(|_| Error::Tls)?;
    verifier
        .verify_client_cert(&cert(certificate)?, &[], UnixTime::now())
        .map_err(|_| Error::Tls)?;
    Ok(())
}

/// Unlike the generic TLS configuration builder, require positive SPKI/key
/// equality, never an unsupported/unknown key-match result.
pub(crate) fn verify_client_key(certificate: &str, key: &str) -> Result<()> {
    let certified = rustls::sign::CertifiedKey::from_der(
        vec![cert(certificate)?],
        rustls_key(key)?,
        &crypto_provider(),
    )
    .map_err(|_| Error::Tls)?;
    certified.keys_match().map_err(|_| Error::Tls)
}

pub(crate) fn verify_agent_key(key: &str) -> Result<()> {
    key_from(key).map(|_| ())
}

pub(crate) fn agent_key() -> Result<String> {
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).map_err(|_| Error::Tls)?;
    Ok(encode(Zeroizing::new(key.serialize_der()).as_slice()))
}
pub(crate) fn csr(device_id: &str, key: &str) -> Result<String> {
    let params = params(device_id, vec![], 2)?;
    let csr = params
        .serialize_request(&key_from(key)?)
        .map_err(|_| Error::Tls)?;
    Ok(encode(csr.der().as_ref()))
}
pub(crate) fn client_config(
    ca: &str,
    credentials: Option<(&str, &str)>,
) -> Result<Arc<ClientConfig>> {
    let builder = ClientConfig::builder_with_provider(Arc::new(crypto_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| Error::Tls)?
        .with_root_certificates(roots(ca)?);
    let mut cfg = match credentials {
        Some((cert_der, key_der)) => builder
            .with_client_auth_cert(vec![cert(cert_der)?], rustls_key(key_der)?)
            .map_err(|_| Error::Tls)?,
        None => builder.with_no_client_auth(),
    };
    cfg.alpn_protocols = vec![ALPN.to_vec()];
    cfg.resumption = Resumption::disabled();
    Ok(Arc::new(cfg))
}

// A single absolute deadline, not a fresh timeout after every read. A slow
// client cannot consume a worker forever by dribbling TLS/application bytes.
pub(crate) struct DeadlineStream {
    socket: TcpStream,
    until: Instant,
}
impl DeadlineStream {
    fn new(socket: TcpStream) -> Result<Self> {
        socket.set_nonblocking(false)?;
        Ok(Self {
            socket,
            until: Instant::now() + IO_BUDGET,
        })
    }
    fn remaining(&self) -> std::io::Result<Duration> {
        self.until
            .checked_duration_since(Instant::now())
            .filter(|t| !t.is_zero())
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::TimedOut, "peer deadline"))
    }
}
impl Read for DeadlineStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.socket.set_read_timeout(Some(self.remaining()?))?;
        self.socket.read(buf)
    }
}
impl Write for DeadlineStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.socket.set_write_timeout(Some(self.remaining()?))?;
        self.socket.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.socket.flush()
    }
}
// A pinned Host can disappear mid-handshake during an ordinary restart.
// Retry only known transport failures, never a rustls alert/verification
// failure or an invalid protocol. All retries use the same endpoint and CA.
fn handshake_error(error: std::io::Error) -> Error {
    use std::io::ErrorKind::*;
    let tls_cause = error
        .get_ref()
        .is_some_and(|e| e.downcast_ref::<rustls::Error>().is_some());
    if !tls_cause
        && matches!(
            error.kind(),
            ConnectionReset
                | ConnectionAborted
                | UnexpectedEof
                | TimedOut
                | WouldBlock
                | BrokenPipe
        )
    {
        Error::Io(error)
    } else {
        Error::Tls
    }
}
pub(crate) type SecureClient = StreamOwned<ClientConnection, DeadlineStream>;
pub(crate) type SecureServer = StreamOwned<ServerConnection, DeadlineStream>;
pub(crate) fn connect(endpoint: SocketAddr, config: Arc<ClientConfig>) -> Result<SecureClient> {
    let socket = TcpStream::connect_timeout(&endpoint, CONNECT_BUDGET)?;
    let mut stream = StreamOwned::new(
        ClientConnection::new(
            config,
            ServerName::try_from(SERVER_NAME).map_err(|_| Error::Tls)?,
        )
        .map_err(|_| Error::Tls)?,
        DeadlineStream::new(socket)?,
    );
    stream
        .conn
        .complete_io(&mut stream.sock)
        .map_err(handshake_error)?;
    if stream.conn.alpn_protocol() != Some(ALPN) || stream.conn.is_handshaking() {
        return Err(Error::Tls);
    }
    Ok(stream)
}
pub(crate) fn accept(socket: TcpStream, config: Arc<ServerConfig>) -> Result<SecureServer> {
    let mut stream = StreamOwned::new(
        ServerConnection::new(config).map_err(|_| Error::Tls)?,
        DeadlineStream::new(socket)?,
    );
    stream
        .conn
        .complete_io(&mut stream.sock)
        .map_err(handshake_error)?;
    if stream.conn.alpn_protocol() != Some(ALPN) || stream.conn.is_handshaking() {
        return Err(Error::Tls);
    }
    Ok(stream)
}

#[cfg(test)]
mod enrollment_certificate_tests {
    use super::*;

    #[test]
    fn recovery_requires_original_ca_current_client_certificate_and_positive_key_match() {
        let id = random_id().unwrap();
        let host = HostKeys::generate(&random_id().unwrap()).unwrap();
        let foreign = HostKeys::generate(&random_id().unwrap()).unwrap();
        let local_key = agent_key().unwrap();
        let other_key = agent_key().unwrap();
        let valid = host
            .sign_client(&id, &csr(&id, &local_key).unwrap())
            .unwrap();
        assert!(verify_client_certificate(&host.ca_cert, &valid).is_ok());
        assert!(verify_client_key(&valid, &local_key).is_ok());
        assert!(verify_client_certificate(&foreign.ca_cert, &valid).is_err());
        assert!(verify_client_key(&valid, &other_key).is_err());

        let ca_cert = cert(&host.ca_cert).unwrap();
        let issuer = Issuer::from_ca_cert_der(&ca_cert, key_from(&host.ca_key).unwrap()).unwrap();
        let mut expired = params(&id, vec![], 2).unwrap();
        let now = OffsetDateTime::now_utc();
        expired.not_before = now - CertDuration::days(3);
        expired.not_after = now - CertDuration::days(1);
        expired.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        expired.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let expired = encode(
            expired
                .signed_by(&key_from(&local_key).unwrap(), &issuer)
                .unwrap()
                .der()
                .as_ref(),
        );
        // Same key and issuing Host, but already expired.
        assert!(verify_client_key(&expired, &local_key).is_ok());
        assert!(verify_client_certificate(&host.ca_cert, &expired).is_err());
    }
}
