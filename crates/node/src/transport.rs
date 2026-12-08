//! Opt-in nonblocking TCP driver. Tests use in-memory Read/Write implementations.
mod encrypted;
mod policy;
mod pq_identity;
#[cfg(feature = "pq-testnet")]
pub mod pq_tls;
use crate::{Clock, Error, Node, PeerId, wire::CHUNK};
use monario_chain::transactions::TransactionVerifier;
pub use encrypted::persistent;
pub(crate) use encrypted::valid_public;
pub use encrypted::{Identity, POOL_DOMAIN, Role, SCAN_DOMAIN, SecureConnection, SecureStream};
pub use pq_identity::PqIdentity;
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

#[cfg(feature = "pq-testnet")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqPeerTarget {
    pub address: SocketAddr,
    pub peer_id: [u8; 32],
    pub certificate_fingerprint: [u8; 32],
}

#[cfg(feature = "pq-testnet")]
pub struct PqTcpConfig {
    pub consensus_profile: [u8; 32],
    pub listen: Option<SocketAddr>,
    pub connect: Vec<PqPeerTarget>,
}

#[cfg(feature = "pq-testnet")]
#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct PqPeerDocument {
    address: String,
    peer_id: String,
    certificate_fingerprint: String,
}

#[cfg(feature = "pq-testnet")]
#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct PqConfigDocument {
    version: u8,
    consensus_profile: String,
    transport_profile: String,
    listen: String,
    peers: Vec<PqPeerDocument>,
}

#[cfg(feature = "pq-testnet")]
impl PqTcpConfig {
    pub fn parse(bytes: &[u8], expected_profile: [u8; 32]) -> Result<Self, Error> {
        if bytes.len() > 6_144 {
            return Err(Error::Configuration);
        }
        let document: PqConfigDocument =
            serde_json::from_slice(bytes).map_err(|_| Error::Configuration)?;
        if document.version != 2
            || parse_pq_hex(&document.consensus_profile)? != expected_profile
            || parse_pq_hex(&document.transport_profile)?
                != pq_tls::transport_profile(expected_profile)
            || document.peers.len() > 32
        {
            return Err(Error::Configuration);
        }
        let listen = if document.listen == "off" {
            None
        } else {
            Some(parse_pq_address(&document.listen, true)?)
        };
        let mut connect = Vec::with_capacity(document.peers.len());
        for peer in document.peers {
            let target = PqPeerTarget {
                address: parse_pq_address(&peer.address, false)?,
                peer_id: parse_pq_hex(&peer.peer_id)?,
                certificate_fingerprint: parse_pq_hex(&peer.certificate_fingerprint)?,
            };
            if target.peer_id == [0; 32]
                || target.certificate_fingerprint == [0; 32]
                || connect.iter().any(|prior: &PqPeerTarget| {
                    prior.address == target.address || prior.peer_id == target.peer_id
                })
            {
                return Err(Error::Configuration);
            }
            connect.push(target);
        }
        Ok(Self {
            consensus_profile: expected_profile,
            listen,
            connect,
        })
    }

    pub fn document(&self) -> Result<Vec<u8>, Error> {
        let document = PqConfigDocument {
            version: 2,
            consensus_profile: encode_pq_hex(&self.consensus_profile),
            transport_profile: encode_pq_hex(&pq_tls::transport_profile(self.consensus_profile)),
            listen: self.listen.map_or_else(|| "off".into(), |address| address.to_string()),
            peers: self
                .connect
                .iter()
                .map(|peer| PqPeerDocument {
                    address: peer.address.to_string(),
                    peer_id: encode_pq_hex(&peer.peer_id),
                    certificate_fingerprint: encode_pq_hex(&peer.certificate_fingerprint),
                })
                .collect(),
        };
        let bytes = serde_json::to_vec(&document).map_err(|_| Error::Configuration)?;
        if bytes.len() > 6_144 {
            return Err(Error::Configuration);
        }
        Ok(bytes)
    }
}

#[cfg(feature = "pq-testnet")]
fn parse_pq_address(value: &str, listen: bool) -> Result<SocketAddr, Error> {
    let address: SocketAddr = value.parse().map_err(|_| Error::Configuration)?;
    if address.port() == 0
        || address.ip().is_multicast()
        || (!listen && address.ip().is_unspecified())
        || matches!(address, SocketAddr::V6(ipv6) if ipv6.scope_id() != 0 || ipv6.flowinfo() != 0)
    {
        return Err(Error::Configuration);
    }
    Ok(address)
}

#[cfg(feature = "pq-testnet")]
fn parse_pq_hex(value: &str) -> Result<[u8; 32], Error> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(Error::Configuration);
    }
    let mut output = [0; 32];
    for (index, pair) in value.as_bytes().chunks_exact(2).enumerate() {
        let nibble = |byte| {
            if byte <= b'9' {
                byte - b'0'
            } else {
                byte - b'a' + 10
            }
        };
        output[index] = nibble(pair[0]) * 16 + nibble(pair[1]);
    }
    Ok(output)
}

#[cfg(feature = "pq-testnet")]
fn encode_pq_hex(value: &[u8; 32]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    value
        .iter()
        .flat_map(|byte| {
            [
                char::from(DIGITS[(byte >> 4) as usize]),
                char::from(DIGITS[(byte & 15) as usize]),
            ]
        })
        .collect()
}

/// Explicit PQ-only P2P transport. It never negotiates or falls back to Noise.
#[cfg(feature = "pq-testnet")]
pub struct PqTcpDriver {
    config: PqTcpConfig,
}

#[cfg(feature = "pq-testnet")]
impl PqTcpDriver {
    pub fn new(config: PqTcpConfig) -> Result<Self, Error> {
        if config.connect.len() > 32
            || config.listen.is_some_and(|address| address.port() == 0)
            || config.connect.iter().any(|peer| {
                peer.address.port() == 0
                    || peer.address.ip().is_unspecified()
                    || peer.address.ip().is_multicast()
                    || peer.peer_id == [0; 32]
                    || peer.certificate_fingerprint == [0; 32]
            })
            || config.connect.iter().enumerate().any(|(index, peer)| {
                config.connect[..index]
                    .iter()
                    .any(|prior| prior.address == peer.address || prior.peer_id == peer.peer_id)
            })
        {
            return Err(Error::Configuration);
        }
        Ok(Self { config })
    }

    /// Explicit activation. Mining and durable node work stay on this owner thread.
    pub fn run<V: TransactionVerifier>(
        &self,
        node: &mut Node<V>,
        identity: &PqIdentity,
        stop: &AtomicBool,
    ) -> Result<(), Error> {
        self.run_with(node, identity, stop, |_, _| Ok(()))
    }

    pub fn run_with<V: TransactionVerifier>(
        &self,
        node: &mut Node<V>,
        identity: &PqIdentity,
        stop: &AtomicBool,
        mut tick: impl FnMut(&mut Node<V>, Clock) -> Result<(), Error>,
    ) -> Result<(), Error> {
        if self.config.connect.iter().any(|peer| peer.peer_id == identity.peer_id()) {
            return Err(Error::Configuration);
        }
        if node.profile != self.config.consensus_profile {
            return Err(Error::Configuration);
        }
        drive(node, stop, |node, stop| self.run_inner(node, identity, stop, &mut tick))
    }

    fn run_inner<V: TransactionVerifier>(
        &self,
        node: &mut Node<V>,
        identity: &PqIdentity,
        stop: &AtomicBool,
        tick: &mut impl FnMut(&mut Node<V>, Clock) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let listener = if let Some(address) = self.config.listen {
            let listener = TcpListener::bind(address).map_err(|_| Error::Io)?;
            listener.set_nonblocking(true).map_err(|_| Error::Io)?;
            Some(listener)
        } else {
            None
        };
        let mut connections: BTreeMap<
            PeerId,
            (SocketAddr, Connection<pq_tls::PqTlsStream<'_>>),
        > = BTreeMap::new();
        let mut retry = policy::RetryPolicy::new();
        let mut credited = BTreeSet::new();
        let began = Instant::now();
        let base_ms = node.last_ms;
        let reserved_outbound = self.config.connect.len().min(node.limits.peers);
        while !stop.load(Ordering::Acquire) && !node.stopped() {
            let clock = Clock {
                monotonic_ms: base_ms
                    .saturating_add(u64::try_from(began.elapsed().as_millis()).unwrap_or(u64::MAX)),
                unix_seconds: SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_err(|_| Error::Clock)?
                    .as_secs(),
            };
            let transport_profile = pq_tls::transport_profile(node.profile);
            if let Some(listener) = &listener {
                for _ in 0..4 {
                    match listener.accept() {
                        Ok((socket, address)) => {
                            if !retry.allows(address.ip(), clock.monotonic_ms)
                                || node.peer_count() >= node.limits.peers - reserved_outbound
                                || connections
                                    .values()
                                    .filter(|(other, _)| other.ip() == address.ip())
                                    .count()
                                    >= 2
                            {
                                continue;
                            }
                            match node.add_peer(clock) {
                                Ok(id) => {
                                    let stream = pq_tls::PqTlsStream::responder(
                                        socket,
                                        identity,
                                        node.profile,
                                        transport_profile,
                                    )
                                    .map_err(|_| Error::Protocol)?;
                                    connections.insert(id, (address, Connection::new(stream)));
                                }
                                Err(Error::Capacity) => {}
                                Err(error) => return Err(error),
                            }
                        }
                        Err(error)
                            if matches!(
                                error.kind(),
                                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                            ) =>
                        {
                            break;
                        }
                        Err(_) => return Err(Error::Io),
                    }
                }
            }
            if node.peer_count() < node.limits.peers
                && let Some(target) = self.config.connect.iter().find(|target| {
                    !connections.values().any(|(address, _)| *address == target.address)
                        && retry.allows(target.address.ip(), clock.monotonic_ms)
                })
            {
                match TcpStream::connect_timeout(&target.address, Duration::from_millis(200)) {
                    Ok(socket) => match node.add_outbound_peer(clock) {
                        Ok(id) => {
                            let stream = pq_tls::PqTlsStream::initiator(
                                socket,
                                identity,
                                target.peer_id,
                                target.certificate_fingerprint,
                                node.profile,
                                transport_profile,
                            )
                            .map_err(|_| Error::Protocol)?;
                            connections.insert(id, (target.address, Connection::new(stream)));
                        }
                        Err(Error::Capacity) => {}
                        Err(error) => return Err(error),
                    },
                    Err(_) => {
                        retry.failure(target.address.ip(), clock.monotonic_ms);
                    }
                }
            }
            let ids: Vec<_> = connections.keys().copied().collect();
            for id in ids {
                let result = if node.contains_peer(id) {
                    connections
                        .get_mut(&id)
                        .expect("listed PQ connection")
                        .1
                        .poll(node, id, clock)
                } else {
                    Err(Error::Protocol)
                };
                if matches!(result, Err(Error::Io | Error::Protocol)) {
                    if let Some((address, _)) = connections.remove(&id) {
                        retry.failure(address.ip(), clock.monotonic_ms);
                    }
                    credited.remove(&id);
                    node.disconnect(id);
                } else {
                    result?;
                    if node.peer_ready(id)
                        && credited.insert(id)
                        && let Some((address, _)) = connections.get(&id)
                    {
                        retry.success(address.ip());
                    }
                }
            }
            node.tick(clock)?;
            tick(node, clock)?;
            std::thread::sleep(Duration::from_millis(10));
        }
        Ok(())
    }
}

struct Connection<S> {
    stream: S,
    input: Box<[u8; CHUNK]>,
    start: usize,
    end: usize,
}
impl<S: Read + Write> Connection<S> {
    pub fn new(stream: S) -> Self {
        Self {
            stream,
            input: Box::new([0; CHUNK]),
            start: 0,
            end: 0,
        }
    }
    /// At most one bounded read and one partial write. Interrupted/WouldBlock
    /// never discard bytes; EOF and zero-length writes close the connection.
    pub fn poll<V: TransactionVerifier>(
        &mut self,
        node: &mut Node<V>,
        id: PeerId,
        clock: Clock,
    ) -> Result<(), Error> {
        if !node.contains_peer(id) {
            return Err(Error::Protocol);
        }
        if node.can_receive(id) {
            if self.start == self.end {
                self.start = 0;
                self.end = 0;
                match self.stream.read(self.input.as_mut_slice()) {
                    Ok(0) => return Err(Error::Io),
                    Ok(n) => self.end = n,
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                        ) => {}
                    Err(_) => return Err(Error::Io),
                }
            }
            if self.start < self.end {
                self.start += node.receive(id, &self.input[self.start..self.end], clock)?;
            }
        }
        if let Some(bytes) = node.outbound(id) {
            match self.stream.write(bytes) {
                Ok(0) => return Err(Error::Io),
                Ok(n) => node.consume_outbound(id, n)?,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) => {}
                Err(_) => return Err(Error::Io),
            }
        }
        Ok(())
    }
}
/// Trusted numeric socket addresses only. Peers cannot supply dial targets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerTarget {
    pub address: SocketAddr,
    pub public_key: [u8; 32],
}
pub struct TcpConfig {
    pub identity: Identity,
    pub listen: Option<SocketAddr>,
    pub connect: Vec<PeerTarget>,
}
/// Construction validates configuration but opens no socket.
pub struct TcpDriver {
    config: TcpConfig,
}
impl TcpDriver {
    pub fn new(config: TcpConfig) -> Result<Self, Error> {
        if config.connect.len() > 32
            || config.connect.iter().any(|p| {
                p.address.port() == 0
                    || p.address.ip().is_unspecified()
                    || p.address.ip().is_multicast()
                    || !encrypted::valid_public(p.public_key)
                    || p.public_key == config.identity.public_key()
            })
            || config
                .connect
                .iter()
                .enumerate()
                .any(|(i, p)| config.connect[..i].iter().any(|q| q.address == p.address))
            || config.listen.is_some_and(|a| a.port() == 0)
        {
            return Err(Error::Configuration);
        }
        Ok(Self { config })
    }
    /// EXPLICIT NETWORK ACTIVATION. Never called by tests or library construction.
    /// All RandomX use and durable mutations stay on this calling thread.
    pub fn run<V: TransactionVerifier>(
        &self,
        node: &mut Node<V>,
        stop: &AtomicBool,
    ) -> Result<(), Error> {
        self.run_with(node, stop, |_, _| Ok(()))
    }
    /// Same loop with one bounded caller step per poll iteration. The step runs on
    /// the node-owning thread after `Node::tick`; an error shuts the driver down.
    pub fn run_with<V: TransactionVerifier>(
        &self,
        node: &mut Node<V>,
        stop: &AtomicBool,
        mut tick: impl FnMut(&mut Node<V>, Clock) -> Result<(), Error>,
    ) -> Result<(), Error> {
        drive(node, stop, |node, stop| {
            self.run_inner(node, stop, &mut tick)
        })
    }
    fn run_inner<V: TransactionVerifier>(
        &self,
        node: &mut Node<V>,
        stop: &AtomicBool,
        tick: &mut impl FnMut(&mut Node<V>, Clock) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let listener = if let Some(addr) = self.config.listen {
            let l = TcpListener::bind(addr).map_err(|_| Error::Io)?;
            l.set_nonblocking(true).map_err(|_| Error::Io)?;
            Some(l)
        } else {
            None
        };
        let mut connections: BTreeMap<PeerId, (SocketAddr, SecureConnection<TcpStream>)> =
            BTreeMap::new();
        let mut retry = policy::RetryPolicy::new();
        let mut credited = BTreeSet::new();
        let began = Instant::now();
        let base_ms = node.last_ms;
        let reserved_outbound = self.config.connect.len().min(node.limits.peers);
        while !stop.load(Ordering::Acquire) && !node.stopped() {
            let clock = Clock {
                monotonic_ms: base_ms
                    .saturating_add(u64::try_from(began.elapsed().as_millis()).unwrap_or(u64::MAX)),
                unix_seconds: SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_err(|_| Error::Clock)?
                    .as_secs(),
            };
            if let Some(listener) = &listener {
                for _ in 0..4 {
                    match listener.accept() {
                        Ok((stream, addr)) => {
                            // Kernel-supplied address only; peer wire data never selects a ban key.
                            if !retry.allows(addr.ip(), clock.monotonic_ms) {
                                continue;
                            }
                            if node.peer_count() >= node.limits.peers - reserved_outbound {
                                continue;
                            }
                            if connections
                                .values()
                                .filter(|(other, _)| other.ip() == addr.ip())
                                .count()
                                >= 2
                            {
                                continue;
                            }
                            stream.set_nonblocking(true).map_err(|_| Error::Io)?;
                            match node.add_peer(clock) {
                                Ok(id) => {
                                    let connection = SecureConnection::new(
                                        stream,
                                        &self.config.identity,
                                        Role::Responder,
                                        node.profile,
                                        clock.monotonic_ms,
                                    )?;
                                    connections.insert(id, (addr, connection));
                                }
                                Err(Error::Capacity) => {}
                                Err(e) => return Err(e),
                            }
                        }
                        Err(e)
                            if matches!(
                                e.kind(),
                                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                            ) =>
                        {
                            break;
                        }
                        Err(_) => return Err(Error::Io),
                    }
                }
            }
            // One bounded dial attempt per iteration; no DNS or advertised-address dialing.
            if node.peer_count() < node.limits.peers
                && let Some(target) = self.config.connect.iter().find(|target| {
                    !connections.values().any(|(a, _)| *a == target.address)
                        && retry.allows(target.address.ip(), clock.monotonic_ms)
                })
            {
                let addr = target.address;
                match TcpStream::connect_timeout(&addr, Duration::from_millis(200)) {
                    Ok(stream) => {
                        stream.set_nonblocking(true).map_err(|_| Error::Io)?;
                        match node.add_outbound_peer(clock) {
                            Ok(id) => {
                                let connection = SecureConnection::new(
                                    stream,
                                    &self.config.identity,
                                    Role::Initiator {
                                        remote_key: target.public_key,
                                    },
                                    node.profile,
                                    clock.monotonic_ms,
                                )?;
                                connections.insert(id, (addr, connection));
                            }
                            Err(Error::Capacity) => {}
                            Err(e) => return Err(e),
                        }
                    }
                    Err(_) => {
                        retry.failure(addr.ip(), clock.monotonic_ms);
                    }
                }
            }
            let ids: Vec<_> = connections.keys().copied().collect();
            for id in ids {
                let result = if node.contains_peer(id) {
                    connections
                        .get_mut(&id)
                        .expect("listed connection")
                        .1
                        .poll(node, id, clock)
                } else {
                    Err(Error::Protocol)
                };
                if matches!(result, Err(Error::Io | Error::Protocol)) {
                    if let Some((addr, _)) = connections.remove(&id) {
                        retry.failure(addr.ip(), clock.monotonic_ms);
                    }
                    credited.remove(&id);
                    node.disconnect(id);
                } else {
                    result?;
                    if node.peer_ready(id)
                        && credited.insert(id)
                        && let Some((addr, _)) = connections.get(&id)
                    {
                        retry.success(addr.ip());
                    }
                }
            }
            node.tick(clock)?;
            tick(node, clock)?;
            std::thread::sleep(Duration::from_millis(10));
        }
        Ok(())
    }
}

// Shared lifecycle; tests supply a memory-only loop, never a socket factory.
pub(crate) fn drive<V: TransactionVerifier>(
    node: &mut Node<V>,
    stop: &AtomicBool,
    run: impl FnOnce(&mut Node<V>, &AtomicBool) -> Result<(), Error>,
) -> Result<(), Error> {
    if stop.load(Ordering::Acquire) {
        return node.shutdown();
    }
    if node.stopped() {
        return Err(Error::Stopped);
    }
    let result = run(node, stop);
    let shutdown = node.shutdown();
    result.and(shutdown)
}

#[cfg(test)]
pub(crate) use encrypted::tests::memory_pair as isolated_memory_pair;

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    struct Mock {
        read: Vec<u8>,
        at: usize,
        written: Vec<u8>,
        calls: usize,
    }
    impl Read for Mock {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            if self.at == self.read.len() {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            let n = (self.read.len() - self.at).min(out.len()).min(7);
            out[..n].copy_from_slice(&self.read[self.at..self.at + n]);
            self.at += n;
            Ok(n)
        }
    }
    impl Write for Mock {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.calls += 1;
            if self.calls.is_multiple_of(2) {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            let n = bytes.len().min(3);
            self.written.extend(&bytes[..n]);
            Ok(n)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    #[test]
    fn partial_io_and_wouldblock_preserve_exact_stream_bytes() {
        let (_dir, mut node) = crate::tests::node();
        let id = node.add_peer(crate::tests::clock(0)).unwrap();
        let hello = crate::tests::hello(&node, [9; 16]);
        let mut expected = node.outbound(id).unwrap().to_vec();
        expected.extend(
            crate::wire::encode(
                node.magic,
                crate::wire::ACK,
                &[],
                node.block_limit,
                node.tx_limit,
            )
            .unwrap(),
        );
        let mut conn = Connection::new(Mock {
            read: hello,
            at: 0,
            written: Vec::new(),
            calls: 0,
        });
        for ms in 0..100 {
            conn.poll(&mut node, id, crate::tests::clock(ms)).unwrap();
            node.tick(crate::tests::clock(ms)).unwrap();
        }
        assert_eq!(conn.stream.written, expected);
        assert!(node.peers[&id].hello);
        assert!(!node.peers[&id].ready);
    }
    #[test]
    fn pre_stopped_driver_opens_no_socket() {
        let (_dir, mut node) = crate::tests::node();
        let driver = TcpDriver::new(TcpConfig {
            identity: Identity::generate().unwrap(),
            listen: Some("127.0.0.1:1".parse().unwrap()),
            connect: vec![],
        })
        .unwrap();
        driver.run(&mut node, &AtomicBool::new(true)).unwrap();
        assert!(node.stopped());
        assert_eq!(node.peer_count(), 0);
    }
    #[test]
    fn bounded_caller_step_runs_inside_the_owning_loop_and_stops_cleanly() {
        let (_dir, mut node) = crate::tests::node();
        let driver = TcpDriver::new(TcpConfig {
            identity: Identity::generate().unwrap(),
            listen: None,
            connect: vec![],
        })
        .unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let signal = stop.clone();
        let mut ticks = 0;
        driver
            .run_with(&mut node, &stop, |_, _| {
                ticks += 1;
                if ticks >= 3 {
                    signal.store(true, Ordering::Release);
                }
                Ok(())
            })
            .unwrap();
        assert_eq!(ticks, 3);
        assert!(node.stopped());
        assert_eq!(node.peer_count(), 0);
        assert_eq!(node.buffered_bytes(), (0, 0));
    }
    #[test]
    fn caller_step_error_requests_shutdown_without_reopening_sockets() {
        let (_dir, mut node) = crate::tests::node();
        let driver = TcpDriver::new(TcpConfig {
            identity: Identity::generate().unwrap(),
            listen: None,
            connect: vec![],
        })
        .unwrap();
        assert_eq!(
            driver.run_with(&mut node, &AtomicBool::new(false), |_, _| Err(
                Error::Protocol
            )),
            Err(Error::Protocol)
        );
        assert!(node.stopped());
        assert_eq!(node.peer_count(), 0);
    }

    #[cfg(feature = "pq-testnet")]
    #[test]
    fn pq_config_is_strict_profile_bound_and_round_trips() {
        let profile = [7; 32];
        let config = PqTcpConfig {
            consensus_profile: profile,
            listen: Some("127.0.0.1:19444".parse().unwrap()),
            connect: vec![PqPeerTarget {
                address: "127.0.0.1:19445".parse().unwrap(),
                peer_id: [8; 32],
                certificate_fingerprint: [9; 32],
            }],
        };
        let document = config.document().unwrap();
        let parsed = PqTcpConfig::parse(&document, profile).unwrap();
        assert_eq!(parsed.listen, config.listen);
        assert_eq!(parsed.connect, config.connect);
        assert!(PqTcpConfig::parse(&document, [6; 32]).is_err());

        let mut unknown = document.clone();
        unknown.pop();
        unknown.extend_from_slice(b",\"allow_legacy_fallback\":true}");
        assert!(PqTcpConfig::parse(&unknown, profile).is_err());

        let mut invalid = config;
        invalid.connect[0].address = "0.0.0.0:19445".parse().unwrap();
        let document = invalid.document().unwrap();
        assert!(PqTcpConfig::parse(&document, profile).is_err());
    }

    #[cfg(feature = "pq-testnet")]
    #[test]
    fn pq_only_stream_authenticates_before_node_handshake_without_noise_fallback() {
        let _serial = crate::tests::REAL.lock().unwrap();
        let (_left_dir, mut left_node) = crate::tests::node();
        let (_right_dir, mut right_node) = crate::tests::node();
        let left_identity = PqIdentity::generate().unwrap();
        let right_identity = PqIdentity::generate().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let socket = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (accepted, _) = listener.accept().unwrap();
        let profile = pq_tls::transport_profile(left_node.profile);
        assert_eq!(left_node.profile, right_node.profile);
        let mut left = Connection::new(
            pq_tls::PqTlsStream::initiator(
                socket,
                &left_identity,
                right_identity.peer_id(),
                pq_tls::certificate_fingerprint(&right_identity).unwrap(),
                left_node.profile,
                profile,
            )
            .unwrap(),
        );
        let mut right = Connection::new(
            pq_tls::PqTlsStream::responder(
                accepted,
                &right_identity,
                right_node.profile,
                profile,
            )
            .unwrap(),
        );
        let left_peer = left_node.add_outbound_peer(crate::tests::clock(0)).unwrap();
        let right_peer = right_node.add_peer(crate::tests::clock(0)).unwrap();
        for ms in 0..1_000 {
            let clock = crate::tests::clock(ms);
            left.poll(&mut left_node, left_peer, clock).unwrap();
            right.poll(&mut right_node, right_peer, clock).unwrap();
            left_node.tick(clock).unwrap();
            right_node.tick(clock).unwrap();
            if left_node.peer_ready(left_peer) && right_node.peer_ready(right_peer) {
                break;
            }
        }
        assert!(left_node.peer_ready(left_peer));
        assert!(right_node.peer_ready(right_peer));
    }
}
