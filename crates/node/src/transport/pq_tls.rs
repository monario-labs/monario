//! Pinned TLS 1.3 credentials for the opt-in PQ testnet transport.

use crate::{Error, transport::PqIdentity};
use ml_dsa::{EncodedVerifyingKey, MlDsa65};
use rustls::{
    ClientConfig, RootCertStore, ServerConfig,
    crypto::CryptoProvider,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime},
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    DigitallySignedStruct,
};
use sha2::{Digest, Sha256};
use std::{io::{self, Read, Write}, net::TcpStream, sync::Arc, time::Instant};

const ALPN: &[u8] = b"monario-pq-test-v2";
const SCAN_ALPN: &[u8] = b"monario-pq-scan-test-v1";
const AUTH_DOMAIN: &[u8] = b"Monario/PQ-peer-auth/test-v2\0";
const PEER_ID_DOMAIN: &[u8] = b"Monario/p2p-peer-id/v2\0";
const EXPORTER_LABEL: &[u8] = b"EXPORTER-Monario-PQ-peer-auth-test-v2";
const HELLO_MAGIC: &[u8; 8] = b"MONAUTH2";
const PUBLIC_KEY_BYTES: usize = 1_952;
const SIGNATURE_BYTES: usize = 3_309;
const HELLO_BYTES: usize = 43 + PUBLIC_KEY_BYTES;
const HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Stable, domain-separated identifier for the strict PQ transport profile.
pub fn transport_profile(consensus_profile: [u8; 32]) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(b"Monario/p2p-transport-profile/v2\0");
    digest.update(consensus_profile);
    digest.update(b"TLSv1.3\0X25519MLKEM768\0ML-DSA-65\0MONARIO-P2P-v2\0");
    digest.finalize().into()
}

/// Domain-separated profile for the read-only wallet page protocol.
pub fn scan_transport_profile(consensus_profile: [u8; 32]) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(b"Monario/wallet-scan-transport-profile/v1\0");
    digest.update(consensus_profile);
    digest.update(b"TLSv1.3\0X25519MLKEM768\0ML-DSA-65\0MONARIO-SCAN-v1\0");
    digest.finalize().into()
}

pub fn certificate_fingerprint(identity: &PqIdentity) -> Result<[u8; 32], Error> {
    let certificate = identity.certificate().ok_or(Error::Configuration)?;
    Ok(Sha256::digest(certificate).into())
}

pub struct PqTlsServerCredentials {
    certificate: CertificateDer<'static>,
    config: Arc<ServerConfig>,
}

impl PqTlsServerCredentials {
    pub fn certificate(&self) -> &CertificateDer<'static> {
        &self.certificate
    }

    pub fn config(&self) -> Arc<ServerConfig> {
        Arc::clone(&self.config)
    }
}

/// Use the certificate persisted with the ML-DSA identity; no key or certificate
/// is generated at node start, so the peer's trust pin remains stable.
pub fn server_credentials(identity: &PqIdentity) -> Result<PqTlsServerCredentials, Error> {
    server_credentials_with_alpn(identity, ALPN)
}

fn server_credentials_with_alpn(
    identity: &PqIdentity,
    alpn: &'static [u8],
) -> Result<PqTlsServerCredentials, Error> {
    let certificate = identity.certificate().ok_or(Error::Configuration)?;
    let certificate = CertificateDer::from(certificate.to_vec());
    let private = identity.private_key_der()?;
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(private.to_vec()));
    let provider = CryptoProvider {
        kx_groups: vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768],
        ..rustls::crypto::aws_lc_rs::default_provider()
    };
    let mut config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| Error::Configuration)?
        .with_no_client_auth()
        .with_single_cert(vec![certificate.clone()], key)
        .map_err(|_| Error::Configuration)?;
    config.alpn_protocols = vec![alpn.to_vec()];
    config.send_tls13_tickets = 0;

    Ok(PqTlsServerCredentials {
        certificate,
        config: Arc::new(config),
    })
}

/// Trust only explicitly supplied peer certificates and offer only the
/// X25519+ML-KEM-768 hybrid group. Session resumption is disabled.
pub fn client_config(roots: RootCertStore) -> Result<ClientConfig, Error> {
    let provider = CryptoProvider {
        kx_groups: vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768],
        ..rustls::crypto::aws_lc_rs::default_provider()
    };
    let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| Error::Configuration)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![ALPN.to_vec()];
    config.resumption = rustls::client::Resumption::disabled();
    Ok(config)
}

/// Pin an outbound peer's complete self-signed ML-DSA certificate by digest.
/// TLS 1.3 CertificateVerify is still checked by rustls; the signed PQ identity
/// exchange below binds the session to the independently configured peer ID.
pub fn client_config_for_peer(certificate_fingerprint: [u8; 32]) -> Result<ClientConfig, Error> {
    client_config_for_peer_with_alpn(certificate_fingerprint, ALPN)
}

fn client_config_for_peer_with_alpn(
    certificate_fingerprint: [u8; 32],
    alpn: &'static [u8],
) -> Result<ClientConfig, Error> {
    let provider = CryptoProvider {
        kx_groups: vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768],
        ..rustls::crypto::aws_lc_rs::default_provider()
    };
    let verifier = FingerprintVerifier {
        fingerprint: certificate_fingerprint,
        algorithms: provider.signature_verification_algorithms,
    };
    let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| Error::Configuration)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    config.alpn_protocols = vec![alpn.to_vec()];
    config.resumption = rustls::client::Resumption::disabled();
    Ok(config)
}

#[derive(Debug)]
struct FingerprintVerifier {
    fingerprint: [u8; 32],
    algorithms: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for FingerprintVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if !intermediates.is_empty()
            || <[u8; 32]>::from(Sha256::digest(end_entity.as_ref())) != self.fingerprint
        {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::UnknownIssuer,
            ));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, signature, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, signature, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

#[derive(Clone, Copy)]
pub enum PqTlsRole {
    Initiator {
        peer_id: [u8; 32],
        certificate_fingerprint: [u8; 32],
    },
    Responder,
}

enum AuthState {
    Tls,
    SendHello,
    ReceiveHello,
    SendSignature,
    ReceiveSignature,
    SendResult,
    ReceiveResult,
    Ready,
    Closed,
}

/// Nonblocking TLS and ML-DSA authentication stream. It returns WouldBlock
/// until both PQ identities and the session-bound transcript are verified.
pub struct PqTlsStream<'a> {
    socket: TcpStream,
    connection: rustls::Connection,
    identity: &'a PqIdentity,
    role: PqTlsRole,
    consensus_profile: [u8; 32],
    transport_profile: [u8; 32],
    alpn: &'static [u8],
    started: Instant,
    state: AuthState,
    exporter: Option<[u8; 32]>,
    local_hello: Vec<u8>,
    send_at: usize,
    receive: Vec<u8>,
    receive_at: usize,
    signature: Vec<u8>,
    transcript: Vec<u8>,
    peer_key: Option<EncodedVerifyingKey<MlDsa65>>,
    local_valid: bool,
}

impl<'a> PqTlsStream<'a> {
    /// Advance the TLS and ML-DSA authentication handshake without reading or
    /// writing application data.
    pub fn advance(&mut self) -> io::Result<bool> {
        self.drive_auth()
    }

    pub fn close(&mut self) {
        self.state = AuthState::Closed;
        self.connection.send_close_notify();
        let _ = self.connection.write_tls(&mut self.socket);
        let _ = self.socket.shutdown(std::net::Shutdown::Both);
    }

    pub fn initiator(
        socket: TcpStream,
        identity: &'a PqIdentity,
        peer_id: [u8; 32],
        certificate_fingerprint: [u8; 32],
        consensus_profile: [u8; 32],
        transport_profile: [u8; 32],
    ) -> Result<Self, Error> {
        Self::initiator_with_alpn(
            socket,
            identity,
            peer_id,
            certificate_fingerprint,
            consensus_profile,
            transport_profile,
            ALPN,
        )
    }

    pub fn scan_initiator(
        socket: TcpStream,
        identity: &'a PqIdentity,
        peer_id: [u8; 32],
        certificate_fingerprint: [u8; 32],
        consensus_profile: [u8; 32],
        transport_profile: [u8; 32],
    ) -> Result<Self, Error> {
        Self::initiator_with_alpn(
            socket,
            identity,
            peer_id,
            certificate_fingerprint,
            consensus_profile,
            transport_profile,
            SCAN_ALPN,
        )
    }

    fn initiator_with_alpn(
        socket: TcpStream,
        identity: &'a PqIdentity,
        peer_id: [u8; 32],
        certificate_fingerprint: [u8; 32],
        consensus_profile: [u8; 32],
        transport_profile: [u8; 32],
        alpn: &'static [u8],
    ) -> Result<Self, Error> {
        let config = Arc::new(client_config_for_peer_with_alpn(
            certificate_fingerprint,
            alpn,
        )?);
        let server_name =
            ServerName::try_from(peer_server_name(&peer_id)).map_err(|_| Error::Configuration)?;
        let connection =
            rustls::ClientConnection::new(config, server_name).map_err(|_| Error::Configuration)?;
        Self::new(
            socket,
            rustls::Connection::Client(connection),
            identity,
            PqTlsRole::Initiator {
                peer_id,
                certificate_fingerprint,
            },
            consensus_profile,
            transport_profile,
            alpn,
        )
    }

    pub fn responder(
        socket: TcpStream,
        identity: &'a PqIdentity,
        consensus_profile: [u8; 32],
        transport_profile: [u8; 32],
    ) -> Result<Self, Error> {
        Self::responder_with_alpn(socket, identity, consensus_profile, transport_profile, ALPN)
    }

    pub fn scan_responder(
        socket: TcpStream,
        identity: &'a PqIdentity,
        consensus_profile: [u8; 32],
        transport_profile: [u8; 32],
    ) -> Result<Self, Error> {
        Self::responder_with_alpn(
            socket,
            identity,
            consensus_profile,
            transport_profile,
            SCAN_ALPN,
        )
    }

    fn responder_with_alpn(
        socket: TcpStream,
        identity: &'a PqIdentity,
        consensus_profile: [u8; 32],
        transport_profile: [u8; 32],
        alpn: &'static [u8],
    ) -> Result<Self, Error> {
        let credentials = server_credentials_with_alpn(identity, alpn)?;
        let connection = rustls::ServerConnection::new(credentials.config())
            .map_err(|_| Error::Configuration)?;
        Self::new(
            socket,
            rustls::Connection::Server(connection),
            identity,
            PqTlsRole::Responder,
            consensus_profile,
            transport_profile,
            alpn,
        )
    }

    fn new(
        socket: TcpStream,
        connection: rustls::Connection,
        identity: &'a PqIdentity,
        role: PqTlsRole,
        consensus_profile: [u8; 32],
        transport_profile: [u8; 32],
        alpn: &'static [u8],
    ) -> Result<Self, Error> {
        socket.set_nonblocking(true).map_err(|_| Error::Io)?;
        let mut hello = Vec::with_capacity(HELLO_BYTES);
        hello.extend_from_slice(HELLO_MAGIC);
        hello.extend_from_slice(&2u16.to_be_bytes());
        hello.push(match role {
            PqTlsRole::Initiator { .. } => 1,
            PqTlsRole::Responder => 2,
        });
        let peer_id = identity.peer_id();
        hello.extend_from_slice(&peer_id);
        hello.extend_from_slice(identity.public_key().as_slice());
        Ok(Self {
            socket,
            connection,
            identity,
            role,
            consensus_profile,
            transport_profile,
            alpn,
            started: Instant::now(),
            state: AuthState::Tls,
            exporter: None,
            local_hello: hello,
            send_at: 0,
            receive: vec![0; HELLO_BYTES],
            receive_at: 0,
            signature: Vec::new(),
            transcript: Vec::new(),
            peer_key: None,
            local_valid: true,
        })
    }

    fn poll_tls(&mut self) -> io::Result<()> {
        if self.connection.wants_write() {
            match self.connection.write_tls(&mut self.socket) {
                Ok(_) => {}
                Err(error) if is_blocked(&error) => {}
                Err(error) => return Err(error),
            }
        }
        if self.connection.wants_read() {
            match self.connection.read_tls(&mut self.socket) {
                Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(_) => {
                    self.connection
                        .process_new_packets()
                        .map_err(|_| io::ErrorKind::InvalidData)?;
                }
                Err(error) if is_blocked(&error) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    fn drive_auth(&mut self) -> io::Result<bool> {
        if matches!(self.state, AuthState::Ready) {
            return Ok(true);
        }
        if self.started.elapsed() >= HANDSHAKE_TIMEOUT {
            return Err(io::ErrorKind::TimedOut.into());
        }
        for _ in 0..4 {
            self.poll_tls()?;
            match self.state {
                AuthState::Tls if !self.connection.is_handshaking() => {
                    if self.connection.protocol_version() != Some(rustls::ProtocolVersion::TLSv1_3)
                        || self.connection.negotiated_key_exchange_group().map(|g| g.name())
                            != Some(rustls::NamedGroup::X25519MLKEM768)
                        || self.connection.alpn_protocol() != Some(self.alpn)
                    {
                        self.state = AuthState::Closed;
                        return Err(io::ErrorKind::PermissionDenied.into());
                    }
                    let mut context = self.consensus_profile.to_vec();
                    context.extend_from_slice(&self.transport_profile);
                    let exporter = self
                        .connection
                        .export_keying_material([0; 32], EXPORTER_LABEL, Some(&context))
                        .map_err(|_| io::ErrorKind::PermissionDenied)?;
                    self.exporter = Some(exporter);
                    self.state = AuthState::SendHello;
                }
                AuthState::SendHello => {
                    let hello = self.local_hello.clone();
                    if !self.send_plain(&hello)? {
                        continue;
                    }
                    self.send_at = 0;
                    self.state = AuthState::ReceiveHello;
                }
                AuthState::ReceiveHello => {
                    if !self.receive_plain()? {
                        continue;
                    }
                    self.make_transcript()?;
                    let signature = self
                        .identity
                        .sign_transcript(&self.transcript)
                        .map_err(|_| io::ErrorKind::PermissionDenied)?;
                    if signature.len() != SIGNATURE_BYTES {
                        return Err(io::ErrorKind::InvalidData.into());
                    }
                    self.signature = signature;
                    self.receive = vec![0; SIGNATURE_BYTES];
                    self.receive_at = 0;
                    self.state = AuthState::SendSignature;
                }
                AuthState::SendSignature => {
                    let signature = self.signature.clone();
                    if !self.send_plain(&signature)? {
                        continue;
                    }
                    self.send_at = 0;
                    self.state = AuthState::ReceiveSignature;
                }
                AuthState::ReceiveSignature => {
                    if !self.receive_plain()? {
                        continue;
                    }
                    self.local_valid = self.verify_signature();
                    self.receive = vec![0; 1];
                    self.receive_at = 0;
                    self.state = AuthState::SendResult;
                }
                AuthState::SendResult => {
                    let status = [u8::from(self.local_valid)];
                    if !self.send_plain(&status)? {
                        continue;
                    }
                    self.send_at = 0;
                    self.state = AuthState::ReceiveResult;
                }
                AuthState::ReceiveResult => {
                    if !self.receive_plain()? {
                        continue;
                    }
                    if !self.local_valid || self.receive[0] != 1 {
                        self.state = AuthState::Closed;
                        return Err(io::ErrorKind::PermissionDenied.into());
                    }
                    self.state = AuthState::Ready;
                    return Ok(true);
                }
                AuthState::Ready => return Ok(true),
                AuthState::Closed => return Err(io::ErrorKind::PermissionDenied.into()),
                AuthState::Tls => {}
            }
        }
        Ok(matches!(self.state, AuthState::Ready))
    }

    fn send_plain(&mut self, bytes: &[u8]) -> io::Result<bool> {
        if self.send_at < bytes.len() {
            let written = match self.connection.writer().write(&bytes[self.send_at..]) {
                Ok(written) => written,
                Err(error) if is_blocked(&error) => 0,
                Err(error) => return Err(error),
            };
            self.send_at += written;
        }
        self.poll_tls()?;
        Ok(self.send_at == bytes.len() && !self.connection.wants_write())
    }

    fn receive_plain(&mut self) -> io::Result<bool> {
        match self.connection.reader().read(&mut self.receive[self.receive_at..]) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(read) => self.receive_at += read,
            Err(error) if is_blocked(&error) => {}
            Err(error) => return Err(error),
        }
        if self.receive_at == self.receive.len() {
            return Ok(true);
        }
        self.poll_tls()?;
        Ok(false)
    }

    fn make_transcript(&mut self) -> io::Result<()> {
        let remote_role = match self.role {
            PqTlsRole::Initiator { .. } => 2,
            PqTlsRole::Responder => 1,
        };
        if &self.receive[..8] != HELLO_MAGIC
            || u16::from_be_bytes([self.receive[8], self.receive[9]]) != 2
            || self.receive[10] != remote_role
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let remote_id: [u8; 32] = self.receive[11..43]
            .try_into()
            .map_err(|_| io::ErrorKind::InvalidData)?;
        let remote_key = EncodedVerifyingKey::<MlDsa65>::try_from(&self.receive[43..])
            .map_err(|_| io::ErrorKind::InvalidData)?;
        if peer_id(&remote_key) != remote_id
            || matches!(self.role, PqTlsRole::Initiator { peer_id: expected, .. } if expected != remote_id)
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let (client_id, server_id, client_key, server_key) = match self.role {
            PqTlsRole::Initiator { .. } => (
                self.identity.peer_id(), remote_id, self.identity.public_key(), remote_key,
            ),
            PqTlsRole::Responder => (
                remote_id, self.identity.peer_id(), remote_key, self.identity.public_key(),
            ),
        };
        let mut transcript = AUTH_DOMAIN.to_vec();
        transcript.push(match self.role {
            PqTlsRole::Initiator { .. } => 1,
            PqTlsRole::Responder => 2,
        });
        transcript.extend_from_slice(&self.consensus_profile);
        transcript.extend_from_slice(&self.transport_profile);
        transcript.extend_from_slice(self.exporter.as_ref().ok_or(io::ErrorKind::InvalidData)?);
        transcript.extend_from_slice(&client_id);
        transcript.extend_from_slice(&server_id);
        transcript.extend_from_slice(client_key.as_slice());
        transcript.extend_from_slice(server_key.as_slice());
        if transcript.len() > 4_096 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.transcript = transcript;
        self.peer_key = Some(remote_key);
        Ok(())
    }

    fn verify_signature(&self) -> bool {
        let Some(peer_key) = self.peer_key.as_ref() else {
            return false;
        };
        let remote_role = match self.role {
            PqTlsRole::Initiator { .. } => 2,
            PqTlsRole::Responder => 1,
        };
        let mut transcript = self.transcript.clone();
        let role_at = AUTH_DOMAIN.len();
        transcript[role_at] = remote_role;
        PqIdentity::verify_transcript(peer_key, &transcript, &self.receive)
    }
}

impl Read for PqTlsStream<'_> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        if !self.drive_auth()? {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        self.poll_tls()?;
        self.connection.reader().read(output)
    }
}

impl Write for PqTlsStream<'_> {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        if input.is_empty() {
            return Ok(0);
        }
        if !self.drive_auth()? {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let written = self.connection.writer().write(input)?;
        self.poll_tls()?;
        // A full TLS send buffer cannot accept plaintext yet. Connection::poll
        // treats a zero-length write as EOF, so retain the frame for retry.
        if written == 0 {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.poll_tls()
    }
}

fn is_blocked(error: &io::Error) -> bool {
    matches!(error.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted)
}

fn peer_id(key: &EncodedVerifyingKey<MlDsa65>) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(PEER_ID_DOMAIN);
    digest.update(key.as_slice());
    digest.finalize().into()
}

pub fn peer_server_name(peer_id: &[u8; 32]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let hex: String = peer_id
        .iter()
        .flat_map(|byte| {
            [
                char::from(DIGITS[(byte >> 4) as usize]),
                char::from(DIGITS[(byte & 15) as usize]),
            ]
        })
        .collect();
    format!("{}.{}.monario", &hex[..32], &hex[32..])
}

#[cfg(test)]
fn profile_is_pq(connection: &rustls::Connection) -> bool {
    connection.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3)
        && connection
            .negotiated_key_exchange_group()
            .map(|group| group.name())
            == Some(rustls::NamedGroup::X25519MLKEM768)
        && connection.alpn_protocol() == Some(ALPN)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::PqIdentity;
    use rustls::pki_types::ServerName;
    use std::{
        io::{Read, Write},
        net::{TcpListener, TcpStream},
        process::{Command, Stdio},
        thread,
    };

    const PROCESS_WORKER: &str = "transport::pq_tls::tests::pq_tls_process_server_worker";

    fn process_read_exact(stream: &mut PqTlsStream<'_>, output: &mut [u8]) {
        let deadline = Instant::now() + HANDSHAKE_TIMEOUT * 2;
        let mut read = 0;
        while read < output.len() {
            match stream.read(&mut output[read..]) {
                Ok(0) => panic!("PQ process transport closed before the message completed"),
                Ok(count) => read += count,
                Err(error) if is_blocked(&error) => thread::yield_now(),
                Err(error) => panic!("PQ process transport read failed: {error}"),
            }
            assert!(
                Instant::now() < deadline,
                "PQ process transport read timed out"
            );
        }
    }

    fn process_write_all(stream: &mut PqTlsStream<'_>, input: &[u8]) {
        let deadline = Instant::now() + HANDSHAKE_TIMEOUT * 2;
        let mut written = 0;
        while written < input.len() {
            match stream.write(&input[written..]) {
                Ok(0) => panic!("PQ process transport returned a zero-length write"),
                Ok(count) => written += count,
                Err(error) if is_blocked(&error) => thread::yield_now(),
                Err(error) => panic!("PQ process transport write failed: {error}"),
            }
            assert!(
                Instant::now() < deadline,
                "PQ process transport write timed out"
            );
        }
    }

    #[test]
    fn pq_tls_process_server_worker() {
        let Some(control_address) = std::env::var_os("MONARIO_PQ_TLS_PROCESS_WORKER") else {
            return;
        };
        let identity = PqIdentity::generate().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let profile = [7; 32];
        let transport = transport_profile(profile);
        let control_address: std::net::SocketAddr =
            control_address.to_str().unwrap().parse().unwrap();
        let mut control = TcpStream::connect(control_address).unwrap();
        writeln!(
            control,
            "{} {} {}",
            listener.local_addr().unwrap(),
            identity
                .peer_id()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>(),
            certificate_fingerprint(&identity)
                .unwrap()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        )
        .unwrap();
        drop(control);
        let (socket, _) = listener.accept().unwrap();
        let mut stream = PqTlsStream::responder(socket, &identity, profile, transport).unwrap();
        let mut request = [0; 4];
        process_read_exact(&mut stream, &mut request);
        assert_eq!(&request, b"PING");
        process_write_all(&mut stream, b"PONG");
    }

    #[test]
    fn pq_tls_authenticates_between_independent_processes() {
        let control_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        control_listener.set_nonblocking(true).unwrap();
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", PROCESS_WORKER])
            .env(
                "MONARIO_PQ_TLS_PROCESS_WORKER",
                control_listener.local_addr().unwrap().to_string(),
            )
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
        let result = (|| {
            let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
            let mut control = loop {
                match control_listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(error) if is_blocked(&error) => {
                        if Instant::now() >= deadline {
                            return Err("PQ server process did not become ready".into());
                        }
                        thread::yield_now();
                    }
                    Err(error) => return Err(format!("PQ readiness channel failed: {error}")),
                }
            };
            control.set_nonblocking(false).unwrap();
            control.set_read_timeout(Some(HANDSHAKE_TIMEOUT)).unwrap();
            let mut ready = String::new();
            control.read_to_string(&mut ready).unwrap();
            let mut fields = ready.split_whitespace();
            let address: std::net::SocketAddr = fields.next().unwrap().parse().unwrap();
            let peer_id = decode_hex_32(fields.next().unwrap());
            let fingerprint = decode_hex_32(fields.next().unwrap());
            assert!(fields.next().is_none());

            let profile = [7; 32];
            let identity = PqIdentity::generate().unwrap();
            let socket = std::net::TcpStream::connect(address).unwrap();
            let mut stream = PqTlsStream::initiator(
                socket,
                &identity,
                peer_id,
                fingerprint,
                profile,
                transport_profile(profile),
            )
            .unwrap();
            process_write_all(&mut stream, b"PING");
            let mut response = [0; 4];
            process_read_exact(&mut stream, &mut response);
            assert_eq!(&response, b"PONG");
            Ok::<(), String>(())
        })();
        if result.is_err() {
            let _ = child.kill();
        }
        let status = child.wait().unwrap();
        assert!(status.success(), "PQ server process failed: {status}");
        result.unwrap();
    }

    fn decode_hex_32(value: &str) -> [u8; 32] {
        assert_eq!(value.len(), 64);
        let mut bytes = [0; 32];
        for (index, byte) in bytes.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16).unwrap();
        }
        bytes
    }

    #[test]
    fn pinned_mldsa_certificate_negotiates_only_the_hybrid_tls_profile() {
        let identity = PqIdentity::generate().unwrap();
        let server_credentials = server_credentials(&identity).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(server_credentials.certificate().clone()).unwrap();
        let client_config = Arc::new(client_config(roots).unwrap());
        let server_config = server_credentials.config();
        let server_name = ServerName::try_from(peer_server_name(&identity.peer_id())).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let mut connection = rustls::ServerConnection::new(server_config).unwrap();
            while connection.is_handshaking() {
                connection.complete_io(&mut socket).unwrap();
            }
            let connection = rustls::Connection::Server(connection);
            assert!(profile_is_pq(&connection));
        });

        let mut socket = std::net::TcpStream::connect(address).unwrap();
        let mut connection = rustls::ClientConnection::new(client_config, server_name).unwrap();
        while connection.is_handshaking() {
            connection.complete_io(&mut socket).unwrap();
        }
        let connection = rustls::Connection::Client(connection);
        assert!(profile_is_pq(&connection));
        server.join().unwrap();
    }

    #[test]
    fn strict_pq_server_rejects_a_classical_only_tls_client() {
        let identity = PqIdentity::generate().unwrap();
        let credentials = server_credentials(&identity).unwrap();
        let server_config = credentials.config();
        let mut roots = RootCertStore::empty();
        roots.add(credentials.certificate().clone()).unwrap();
        let classical_provider = CryptoProvider {
            kx_groups: vec![rustls::crypto::aws_lc_rs::kx_group::X25519],
            ..rustls::crypto::aws_lc_rs::default_provider()
        };
        let client_config = Arc::new(
            ClientConfig::builder_with_provider(Arc::new(classical_provider))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );
        let server_name = ServerName::try_from(peer_server_name(&identity.peer_id())).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket.set_read_timeout(Some(HANDSHAKE_TIMEOUT)).unwrap();
            socket.set_write_timeout(Some(HANDSHAKE_TIMEOUT)).unwrap();
            let mut connection = rustls::ServerConnection::new(server_config).unwrap();
            assert!(connection.complete_io(&mut socket).is_err());
        });

        let mut socket = TcpStream::connect(address).unwrap();
        socket.set_read_timeout(Some(HANDSHAKE_TIMEOUT)).unwrap();
        socket.set_write_timeout(Some(HANDSHAKE_TIMEOUT)).unwrap();
        let mut connection = rustls::ClientConnection::new(client_config, server_name).unwrap();
        assert!(connection.complete_io(&mut socket).is_err());
        server.join().unwrap();
    }

    #[test]
    fn nonblocking_pq_stream_authenticates_before_exchanging_application_data() {
        let server_identity = PqIdentity::generate().unwrap();
        let client_identity = PqIdentity::generate().unwrap();
        let certificate = server_identity.certificate().unwrap();
        let fingerprint: [u8; 32] = Sha256::digest(certificate).into();
        let server_peer_id = server_identity.peer_id();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (socket, _) = listener.accept().unwrap();
            let mut stream = PqTlsStream::responder(
                socket,
                &server_identity,
                [7; 32],
                [9; 32],
            )
            .unwrap();
            let deadline = Instant::now() + HANDSHAKE_TIMEOUT * 2;
            let mut request = [0; 4];
            loop {
                match stream.read(&mut request) {
                    Ok(4) => break,
                    Ok(_) => panic!("unexpected short application message"),
                    Err(error) if is_blocked(&error) => {}
                    Err(error) => panic!("PQ server authentication/read failed: {error}"),
                }
                assert!(Instant::now() < deadline, "PQ server authentication timed out");
                thread::yield_now();
            }
            assert_eq!(&request, b"ping");
            // A slow proof check can outlast the handshake deadline.
            stream.started = Instant::now() - HANDSHAKE_TIMEOUT;
            let mut record = vec![0; 400_000];
            process_read_exact(&mut stream, &mut record);
            assert!(record.iter().all(|byte| *byte == 7));
            stream.connection.set_buffer_limit(Some(0));
            assert_eq!(
                stream.write(b"pong").unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
            stream.connection.set_buffer_limit(Some(65536));
            let mut sent = 0;
            while sent < 4 {
                match stream.write(&b"pong"[sent..]) {
                    Ok(0) => panic!("PQ server write returned zero"),
                    Ok(count) => sent += count,
                    Err(error) if is_blocked(&error) => {}
                    Err(error) => panic!("PQ server write failed: {error}"),
                }
                assert!(Instant::now() < deadline, "PQ server write timed out");
                thread::yield_now();
            }
        });

        let socket = std::net::TcpStream::connect(address).unwrap();
        let mut client = PqTlsStream::initiator(
            socket,
            &client_identity,
            server_peer_id,
            fingerprint,
            [7; 32],
            [9; 32],
        )
        .unwrap();
        let deadline = Instant::now() + HANDSHAKE_TIMEOUT * 2;
        let mut sent = 0;
        while sent < 4 {
            match client.write(&b"ping"[sent..]) {
                Ok(0) => panic!("PQ client write returned zero"),
                Ok(count) => sent += count,
                Err(error) if is_blocked(&error) => {}
                Err(error) => panic!("PQ client authentication/write failed: {error}"),
            }
            assert!(Instant::now() < deadline, "PQ client authentication timed out");
            thread::yield_now();
        }
        process_write_all(&mut client, &vec![7; 400_000]);
        let mut response = [0; 4];
        loop {
            match client.read(&mut response) {
                Ok(4) => break,
                Ok(_) => panic!("unexpected short application response"),
                Err(error) if is_blocked(&error) => {}
                Err(error) => panic!("PQ client read failed: {error}"),
            }
            assert!(Instant::now() < deadline, "PQ client read timed out");
            thread::yield_now();
        }
        assert_eq!(&response, b"pong");
        server.join().unwrap();
    }

    #[test]
    fn pq_mismatched_consensus_profile_fails_before_application_data() {
        let server_identity = PqIdentity::generate().unwrap();
        let client_identity = PqIdentity::generate().unwrap();
        let fingerprint: [u8; 32] = Sha256::digest(server_identity.certificate().unwrap()).into();
        let server_peer_id = server_identity.peer_id();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (socket, _) = listener.accept().unwrap();
            let mut stream = PqTlsStream::responder(
                socket,
                &server_identity,
                [7; 32],
                [9; 32],
            )
            .unwrap();
            let deadline = Instant::now() + HANDSHAKE_TIMEOUT * 2;
            let mut application_data = [0; 1];
            loop {
                match stream.read(&mut application_data) {
                    Err(error) if error.kind() == io::ErrorKind::PermissionDenied => break,
                    Err(error) if is_blocked(&error) => {}
                    result => panic!("mismatched profile unexpectedly exposed the stream: {result:?}"),
                }
                assert!(
                    Instant::now() < deadline,
                    "mismatched profile authentication timed out"
                );
                thread::yield_now();
            }
        });

        let socket = std::net::TcpStream::connect(address).unwrap();
        let mut client = PqTlsStream::initiator(
            socket,
            &client_identity,
            server_peer_id,
            fingerprint,
            [8; 32],
            [9; 32],
        )
        .unwrap();
        let deadline = Instant::now() + HANDSHAKE_TIMEOUT * 2;
        loop {
            match client.write(b"x") {
                Err(error) if error.kind() == io::ErrorKind::PermissionDenied => break,
                Err(error) if is_blocked(&error) => {}
                result => panic!("mismatched profile unexpectedly exposed the stream: {result:?}"),
            }
            assert!(
                Instant::now() < deadline,
                "mismatched profile authentication timed out"
            );
            thread::yield_now();
        }
        server.join().unwrap();
    }

    #[test]
    fn pq_transport_rejects_a_classical_only_tls_peer() {
        let identity = PqIdentity::generate().unwrap();
        let certificate = CertificateDer::from(identity.certificate().unwrap().to_vec());
        let private = identity.private_key_der().unwrap();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(private.to_vec()));
        let provider = CryptoProvider {
            kx_groups: vec![rustls::crypto::aws_lc_rs::kx_group::X25519],
            ..rustls::crypto::aws_lc_rs::default_provider()
        };
        let server_config = ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![certificate.clone()], key)
            .unwrap();
        let server_config = Arc::new(server_config);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(HANDSHAKE_TIMEOUT))
                .unwrap();
            let mut connection = rustls::ServerConnection::new(server_config).unwrap();
            while connection.is_handshaking() {
                if connection.complete_io(&mut socket).is_err() {
                    return;
                }
            }
            panic!("classical-only TLS peer unexpectedly completed the handshake");
        });

        let socket = TcpStream::connect(address).unwrap();
        let mut stream = PqTlsStream::initiator(
            socket,
            &identity,
            identity.peer_id(),
            certificate_fingerprint(&identity).unwrap(),
            [7; 32],
            transport_profile([7; 32]),
        )
        .unwrap();
        let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
        let mut byte = [0; 1];
        loop {
            match stream.read(&mut byte) {
                Err(error) if is_blocked(&error) => thread::yield_now(),
                Err(_) => break,
                Ok(_) => panic!("classical-only TLS peer passed PQ transport auth"),
            }
            assert!(
                Instant::now() < deadline,
                "classical-only TLS peer was not rejected"
            );
        }
        server.join().unwrap();
    }
}
