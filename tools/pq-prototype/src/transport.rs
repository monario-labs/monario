//! Isolated blocking TLS transport prototype for a future PQ testnet profile.
//!
//! This module is not used by Monario's node driver. It requires standard
//! blocking TCP sockets, TLS 1.3 X25519MLKEM768, and mutual exporter-bound
//! ML-DSA-65 proofs before returning an application stream.

use std::{
    io::{self, Read, Write},
    net::TcpStream,
    sync::Arc,
    time::Duration,
};

use getrandom::SysRng;
use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, Generate, Keypair, MlDsa65, Signature,
    SignatureEncoding, Verifier, signature::RandomizedSigner,
};
use rustls::crypto::CryptoProvider;
use rustls::{
    Connection, NamedGroup, RootCertStore,
    client::ClientConfig,
    pki_types::{CertificateDer, PrivateKeyDer, ServerName},
    server::ServerConfig as RustlsServerConfig,
};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub const PEER_AUTH_ALPN: &[u8] = b"monario-pq-test-v2";
pub type PublicKey = EncodedVerifyingKey<MlDsa65>;

const PEER_AUTH_MAGIC: &[u8; 8] = b"MONAUTH2";
const PEER_AUTH_DOMAIN: &[u8] = b"Monario/PQ-peer-auth/test-v2\0";
const PEER_ID_DOMAIN: &[u8] = b"Monario/p2p-peer-id/v2\0";
const EXPORTER_LABEL: &[u8] = b"EXPORTER-Monario-PQ-peer-auth-test-v2";
const PUBLIC_KEY_LEN: usize = 1_952;
const SIGNATURE_LEN: usize = 3_309;
const AUTH_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    Tls(rustls::Error),
    Configuration,
    Authentication,
    Entropy,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(_) => f.write_str("PQ transport I/O failed"),
            Self::Tls(_) => f.write_str("PQ TLS handshake failed"),
            Self::Configuration => f.write_str("PQ transport profile mismatch"),
            Self::Authentication => f.write_str("PQ peer authentication failed"),
            Self::Entropy => f.write_str("PQ signing randomness unavailable"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Tls(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<rustls::Error> for Error {
    fn from(error: rustls::Error) -> Self {
        Self::Tls(error)
    }
}

/// A transport-only ML-DSA identity. Never reuse a wallet spending key here.
pub struct Identity {
    signing_key: ml_dsa::SigningKey<MlDsa65>,
}

impl Identity {
    pub fn generate() -> Self {
        Self {
            signing_key: ml_dsa::SigningKey::<MlDsa65>::generate(),
        }
    }

    pub fn public_key(&self) -> PublicKey {
        self.signing_key.verifying_key().encode()
    }

    pub fn peer_id(&self) -> [u8; 32] {
        peer_id(&self.public_key())
    }
}

/// A pin is required for configured outbound connections. Public inbound peers
/// may use `Any`, which authenticates key possession but grants no extra trust.
pub enum PeerPolicy {
    Pinned(PublicKey),
    Any,
}

pub struct AuthenticatedConnection {
    inner: TlsIo,
    remote_key: PublicKey,
    remote_id: [u8; 32],
}

struct TlsIo {
    connection: Connection,
    socket: TcpStream,
}

impl Read for TlsIo {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        match &mut self.connection {
            Connection::Client(connection) => {
                rustls::Stream::new(connection, &mut self.socket).read(buffer)
            }
            Connection::Server(connection) => {
                rustls::Stream::new(connection, &mut self.socket).read(buffer)
            }
        }
    }
}

impl Write for TlsIo {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        match &mut self.connection {
            Connection::Client(connection) => {
                rustls::Stream::new(connection, &mut self.socket).write(buffer)
            }
            Connection::Server(connection) => {
                rustls::Stream::new(connection, &mut self.socket).write(buffer)
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match &mut self.connection {
            Connection::Client(connection) => {
                rustls::Stream::new(connection, &mut self.socket).flush()
            }
            Connection::Server(connection) => {
                rustls::Stream::new(connection, &mut self.socket).flush()
            }
        }
    }
}

impl AuthenticatedConnection {
    pub fn remote_public_key(&self) -> &PublicKey {
        &self.remote_key
    }

    pub fn remote_peer_id(&self) -> [u8; 32] {
        self.remote_id
    }
}

impl Read for AuthenticatedConnection {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.inner.read(buffer)
    }
}

impl Write for AuthenticatedConnection {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.inner.write(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Build a TLS 1.3 client that offers only X25519MLKEM768 and this test ALPN.
pub fn client_config(roots: RootCertStore) -> Result<ClientConfig, Error> {
    let provider = CryptoProvider {
        kx_groups: vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768],
        ..rustls::crypto::aws_lc_rs::default_provider()
    };
    let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![PEER_AUTH_ALPN.to_vec()];
    config.resumption = rustls::client::Resumption::disabled();
    Ok(config)
}

/// Build a TLS 1.3 server that offers only X25519MLKEM768 and this test ALPN.
pub fn server_config(
    certificates: Vec<CertificateDer<'static>>,
    private_key: PrivateKeyDer<'static>,
) -> Result<RustlsServerConfig, Error> {
    let provider = CryptoProvider {
        kx_groups: vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768],
        ..rustls::crypto::aws_lc_rs::default_provider()
    };
    let mut config = RustlsServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(certificates, private_key)?;
    config.alpn_protocols = vec![PEER_AUTH_ALPN.to_vec()];
    // Rustls defaults to no server session storage and no ticket production.
    // Keep resumption disabled for this prototype's authenticated sessions.
    Ok(config)
}

/// Authenticate a configured outbound peer before exposing the TLS stream.
pub fn connect(
    socket: TcpStream,
    config: ClientConfig,
    server_name: &str,
    identity: &Identity,
    expected_peer: PublicKey,
    consensus_profile: [u8; 32],
    transport_profile: [u8; 32],
) -> Result<AuthenticatedConnection, Error> {
    socket.set_read_timeout(Some(AUTH_TIMEOUT))?;
    socket.set_write_timeout(Some(AUTH_TIMEOUT))?;
    let server_name =
        ServerName::try_from(server_name.to_owned()).map_err(|_| Error::Configuration)?;
    let connection = rustls::ClientConnection::new(Arc::new(config), server_name)?;
    authenticate(
        Connection::Client(connection),
        socket,
        Role::Client,
        identity,
        PeerPolicy::Pinned(expected_peer),
        consensus_profile,
        transport_profile,
    )
}

/// Authenticate an inbound peer before exposing the TLS stream.
pub fn accept(
    socket: TcpStream,
    config: RustlsServerConfig,
    identity: &Identity,
    peer_policy: PeerPolicy,
    consensus_profile: [u8; 32],
    transport_profile: [u8; 32],
) -> Result<AuthenticatedConnection, Error> {
    socket.set_read_timeout(Some(AUTH_TIMEOUT))?;
    socket.set_write_timeout(Some(AUTH_TIMEOUT))?;
    let connection = rustls::ServerConnection::new(Arc::new(config))?;
    authenticate(
        Connection::Server(connection),
        socket,
        Role::Server,
        identity,
        peer_policy,
        consensus_profile,
        transport_profile,
    )
}

#[derive(Clone, Copy)]
enum Role {
    Client,
    Server,
}

impl Role {
    fn wire(self) -> u8 {
        match self {
            Self::Client => 1,
            Self::Server => 2,
        }
    }

    fn opposite(self) -> u8 {
        match self {
            Self::Client => Role::Server.wire(),
            Self::Server => Role::Client.wire(),
        }
    }
}

fn peer_id(public_key: &PublicKey) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(PEER_ID_DOMAIN);
    digest.update(public_key.as_slice());
    digest.finalize().into()
}

fn auth_message(
    role: Role,
    consensus_profile: &[u8; 32],
    transport_profile: &[u8; 32],
    exporter: &[u8; 32],
    client_id: &[u8; 32],
    server_id: &[u8; 32],
    client_key: &PublicKey,
    server_key: &PublicKey,
) -> Vec<u8> {
    let mut message = PEER_AUTH_DOMAIN.to_vec();
    message.push(role.wire());
    message.extend_from_slice(consensus_profile);
    message.extend_from_slice(transport_profile);
    message.extend_from_slice(exporter);
    message.extend_from_slice(client_id);
    message.extend_from_slice(server_id);
    message.extend_from_slice(client_key.as_slice());
    message.extend_from_slice(server_key.as_slice());
    message
}

fn authenticate(
    mut connection: Connection,
    mut socket: TcpStream,
    role: Role,
    identity: &Identity,
    peer_policy: PeerPolicy,
    consensus_profile: [u8; 32],
    transport_profile: [u8; 32],
) -> Result<AuthenticatedConnection, Error> {
    while connection.is_handshaking() {
        connection.complete_io(&mut socket)?;
    }
    if connection.protocol_version() != Some(rustls::ProtocolVersion::TLSv1_3)
        || connection
            .negotiated_key_exchange_group()
            .map(|group| group.name())
            != Some(NamedGroup::X25519MLKEM768)
        || connection.alpn_protocol() != Some(PEER_AUTH_ALPN)
    {
        return Err(Error::Configuration);
    }

    let mut exporter_context = consensus_profile.to_vec();
    exporter_context.extend_from_slice(&transport_profile);
    let exporter = Zeroizing::new(
        connection
            .export_keying_material([0; 32], EXPORTER_LABEL, Some(&exporter_context))
            .map_err(Error::Tls)?,
    );

    let local_key = identity.public_key();
    let local_id = peer_id(&local_key);
    let mut local_hello = Vec::with_capacity(8 + 2 + 1 + 32 + PUBLIC_KEY_LEN);
    local_hello.extend_from_slice(PEER_AUTH_MAGIC);
    local_hello.extend_from_slice(&2u16.to_be_bytes());
    local_hello.push(role.wire());
    local_hello.extend_from_slice(&local_id);
    local_hello.extend_from_slice(local_key.as_slice());

    let mut stream = TlsIo { connection, socket };
    stream.write_all(&local_hello)?;
    stream.flush()?;
    let mut remote_hello = vec![0; local_hello.len()];
    stream.read_exact(&mut remote_hello)?;
    if &remote_hello[..8] != PEER_AUTH_MAGIC
        || u16::from_be_bytes([remote_hello[8], remote_hello[9]]) != 2
        || remote_hello[10] != role.opposite()
    {
        return Err(Error::Authentication);
    }
    let remote_id: [u8; 32] = remote_hello[11..43]
        .try_into()
        .map_err(|_| Error::Authentication)?;
    let remote_key: PublicKey = remote_hello[43..]
        .try_into()
        .map_err(|_| Error::Authentication)?;
    if peer_id(&remote_key) != remote_id {
        return Err(Error::Authentication);
    }
    let pin_matches = match peer_policy {
        PeerPolicy::Pinned(pin) => pin == remote_key,
        PeerPolicy::Any => true,
    };

    let (client_id, server_id, client_key, server_key) = match role {
        Role::Client => (local_id, remote_id, &local_key, &remote_key),
        Role::Server => (remote_id, local_id, &remote_key, &local_key),
    };
    let message = auth_message(
        role,
        &consensus_profile,
        &transport_profile,
        &exporter,
        &client_id,
        &server_id,
        client_key,
        server_key,
    );
    let mut rng = SysRng;
    let signature = identity
        .signing_key
        .expanded_key()
        .try_sign_with_rng(&mut rng, &message)
        .map_err(|_| Error::Entropy)?
        .to_bytes();
    stream.write_all(signature.as_slice())?;
    stream.flush()?;
    let mut remote_signature = vec![0; SIGNATURE_LEN];
    stream.read_exact(&mut remote_signature)?;
    let remote_message = auth_message(
        match role {
            Role::Client => Role::Server,
            Role::Server => Role::Client,
        },
        &consensus_profile,
        &transport_profile,
        &exporter,
        &client_id,
        &server_id,
        client_key,
        server_key,
    );
    let encoded_signature: EncodedSignature<MlDsa65> = remote_signature
        .as_slice()
        .try_into()
        .map_err(|_| Error::Authentication)?;
    let verifying_key = ml_dsa::VerifyingKey::<MlDsa65>::decode(&remote_key);
    let valid_signature = Signature::<MlDsa65>::decode(&encoded_signature)
        .is_some_and(|signature| verifying_key.verify(&remote_message, &signature).is_ok());
    let local_ok = pin_matches && valid_signature;
    stream.write_all(&[u8::from(local_ok)])?;
    stream.flush()?;
    let mut remote_ok = [0];
    stream.read_exact(&mut remote_ok)?;
    if !local_ok || remote_ok != [1] {
        return Err(Error::Authentication);
    }

    Ok(AuthenticatedConnection {
        inner: stream,
        remote_key,
        remote_id,
    })
}
