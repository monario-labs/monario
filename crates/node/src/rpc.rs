//! Bounded, authenticated, read-only management RPC.
//!
//! Construction binds a listener only through the explicit `Server::bind`
//! activation. It never mutates chain, wallet, mining or peer trust state. The
//! token is compared in constant time; requests and responses are bounded; every
//! error is generic. This is not a wallet API and never signs or exports secrets.
use crate::{Error, Node};
use monario_chain::transactions::TransactionVerifier;
use serde_json::{Value, json};
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
};

pub const MAX_CONNECTIONS: usize = 8;
pub const MAX_REQUEST: usize = 16 * 1024;
pub const MAX_RESPONSE: usize = 64 * 1024;
pub const MAX_REQUESTS_PER_CONNECTION: usize = 256;
pub const IDLE_MS: u64 = 30_000;
pub const TOKEN_BYTES: usize = 32;
const READ_CHUNK: usize = 4096;
/// Bounded page for the read-only explorer mempool view.
const EXPLORER_MEMPOOL_MAX_PAGE: usize = 24;
const EXPLORER_MEMPOOL_DEFAULT_PAGE: usize = 12;
const EXPLORER_MEMPOOL_MAX_OFFSET: u64 = 100_000;
/// Headers sampled for the estimated network hashrate. A bounded window keeps
/// each recomputation cheap while still smoothing single-block variance.
const EXPLORER_STATS_WINDOW: u64 = 64;
/// Two elapsed intervals are required before an estimate is offered.
const EXPLORER_STATS_MIN_INTERVALS: u64 = 2;

pub struct Config {
    pub bind: SocketAddr,
    pub token: [u8; TOKEN_BYTES],
    /// Explicit opt-in for a non-loopback bind. Loopback is the default policy.
    pub allow_remote: bool,
}

/// Parse a 64-character lowercase hexadecimal token, optionally terminated by a
/// single newline. An all-zero token is rejected; the operator must supply
/// independent randomness (for example, 32 bytes from a CSPRNG).
pub fn parse_token(bytes: &[u8]) -> Result<[u8; TOKEN_BYTES], Error> {
    let bytes = bytes
        .strip_suffix(b"\r\n")
        .or_else(|| bytes.strip_suffix(b"\n"))
        .unwrap_or(bytes);
    if bytes.len() != TOKEN_BYTES * 2
        || !bytes
            .iter()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
    {
        return Err(Error::Configuration);
    }
    let mut token = [0u8; TOKEN_BYTES];
    for (index, pair) in bytes.chunks_exact(2).enumerate() {
        let digit = |b: u8| if b <= b'9' { b - b'0' } else { b - b'a' + 10 };
        token[index] = digit(pair[0]) * 16 + digit(pair[1]);
    }
    if token == [0; TOKEN_BYTES] {
        return Err(Error::Configuration);
    }
    Ok(token)
}

impl Config {
    fn validate(&self) -> Result<(), Error> {
        if self.bind.port() == 0
            || self.bind.ip().is_unspecified()
            || self.bind.ip().is_multicast()
            || self.token == [0; TOKEN_BYTES]
        {
            return Err(Error::Configuration);
        }
        if !self.allow_remote && !self.bind.ip().is_loopback() {
            return Err(Error::Configuration);
        }
        Ok(())
    }
}

pub struct Server {
    listener: TcpListener,
    token: [u8; TOKEN_BYTES],
    connections: Vec<Connection<TcpStream>>,
    explorer_block: ExplorerBlock,
}

impl Server {
    /// EXPLICIT BIND. Never called by library construction or tests.
    pub fn bind(config: Config) -> Result<Self, Error> {
        config.validate()?;
        let listener = TcpListener::bind(config.bind).map_err(|_| Error::Configuration)?;
        listener
            .set_nonblocking(true)
            .map_err(|_| Error::Configuration)?;
        Ok(Self {
            listener,
            token: config.token,
            connections: Vec::new(),
            explorer_block: ExplorerBlock::default(),
        })
    }

    /// One bounded, non-blocking poll. A bad connection is dropped; listener
    /// failure is fatal to the caller's runtime.
    pub fn poll<V: TransactionVerifier>(
        &mut self,
        node: &Node<V>,
        now_ms: u64,
    ) -> Result<(), Error> {
        loop {
            match self.listener.accept() {
                Ok((stream, _)) => {
                    if self.connections.len() >= MAX_CONNECTIONS {
                        continue;
                    }
                    if stream.set_nonblocking(true).is_err() {
                        continue;
                    }
                    self.connections.push(Connection::new(stream, now_ms));
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(_) => return Err(Error::Io),
            }
        }
        let token = self.token;
        let block = &mut self.explorer_block;
        self.connections
            .retain_mut(|connection| connection.poll_cached(node, &token, now_ms, block).is_ok());
        Ok(())
    }
}

struct Connection<S> {
    stream: S,
    token: [u8; TOKEN_BYTES],
    token_have: usize,
    authenticated: bool,
    read: Vec<u8>,
    write: Vec<u8>,
    write_at: usize,
    requests: usize,
    last: u64,
}

impl<S: Read + Write> Connection<S> {
    fn new(stream: S, now: u64) -> Self {
        Self {
            stream,
            token: [0; TOKEN_BYTES],
            token_have: 0,
            authenticated: false,
            read: Vec::new(),
            write: Vec::new(),
            write_at: 0,
            requests: 0,
            last: now,
        }
    }

    #[cfg(test)]
    fn poll<V: TransactionVerifier>(
        &mut self,
        node: &Node<V>,
        expected: &[u8; TOKEN_BYTES],
        now: u64,
    ) -> Result<(), ()> {
        self.poll_cached(node, expected, now, &mut ExplorerBlock::default())
    }

    fn poll_cached<V: TransactionVerifier>(
        &mut self,
        node: &Node<V>,
        expected: &[u8; TOKEN_BYTES],
        now: u64,
        block: &mut ExplorerBlock,
    ) -> Result<(), ()> {
        if now.saturating_sub(self.last) > IDLE_MS || self.requests > MAX_REQUESTS_PER_CONNECTION {
            return Err(());
        }
        if self.write_at < self.write.len() {
            match self.stream.write(&self.write[self.write_at..]) {
                Ok(0) => return Err(()),
                Ok(written) => self.write_at += written,
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                    ) => {}
                Err(_) => return Err(()),
            }
            if self.write_at == self.write.len() {
                self.write.clear();
                self.write_at = 0;
            }
        }
        if !self.authenticated {
            match self
                .stream
                .read(&mut self.token[self.token_have..TOKEN_BYTES])
            {
                Ok(0) => return Err(()),
                Ok(read) => {
                    self.token_have += read;
                    if self.token_have == TOKEN_BYTES {
                        if !constant_time_eq(&self.token, expected) {
                            return Err(());
                        }
                        self.authenticated = true;
                        self.write.push(0);
                    }
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                    ) => {}
                Err(_) => return Err(()),
            }
        }
        if self.authenticated {
            let mut chunk = [0u8; READ_CHUNK];
            match self.stream.read(&mut chunk) {
                Ok(0) => return Err(()),
                Ok(read) => {
                    self.read.extend_from_slice(&chunk[..read]);
                    self.last = now;
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                    ) => {}
                Err(_) => return Err(()),
            }
            if self.read.len() > MAX_REQUEST + 1 {
                return Err(());
            }
            while let Some(position) = self.read.iter().position(|byte| *byte == b'\n') {
                let line: Vec<u8> = self.read.drain(..=position).collect();
                let line = &line[..line.len().saturating_sub(1)];
                if line.len() > MAX_REQUEST {
                    return Err(());
                }
                self.requests = self.requests.saturating_add(1);
                if self.requests > MAX_REQUESTS_PER_CONNECTION {
                    return Err(());
                }
                let response = handle_request_cached(node, line, block);
                if self
                    .write
                    .len()
                    .saturating_sub(self.write_at)
                    .saturating_add(response.len() + 1)
                    > MAX_RESPONSE
                {
                    return Err(());
                }
                self.write.extend_from_slice(&response);
                self.write.push(b'\n');
            }
            if self.read.len() > MAX_REQUEST {
                return Err(());
            }
        }
        Ok(())
    }
}

fn constant_time_eq(a: &[u8; TOKEN_BYTES], b: &[u8; TOKEN_BYTES]) -> bool {
    let mut difference = 0u8;
    for index in 0..TOKEN_BYTES {
        difference |= a[index] ^ b[index];
    }
    difference == 0
}

fn response(id: Value, result: Value) -> Vec<u8> {
    let bytes = serde_json::to_vec(&json!({"id": id, "ok": true, "result": result}))
        .unwrap_or_else(|_| b"{\"ok\":false,\"error\":\"internal\"}".to_vec());
    if bytes.len() > MAX_RESPONSE {
        return error(id, "response-too-large");
    }
    bytes
}

fn error(id: Value, code: &'static str) -> Vec<u8> {
    serde_json::to_vec(&json!({"id": id, "ok": false, "error": code}))
        .unwrap_or_else(|_| b"{\"ok\":false,\"error\":\"internal\"}".to_vec())
}

fn hash(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64
        || !text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    let mut out = [0u8; 32];
    for (index, pair) in text.as_bytes().chunks_exact(2).enumerate() {
        let digit = |b: u8| if b <= b'9' { b - b'0' } else { b - b'a' + 10 };
        out[index] = digit(pair[0]) * 16 + digit(pair[1]);
    }
    Some(out)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn params_id(params: Option<&Value>) -> Result<[u8; 32], &'static str> {
    let params = params.ok_or("invalid-params")?;
    let text = params
        .get("id")
        .and_then(|value| value.as_str())
        .ok_or("invalid-params")?;
    hash(text).ok_or("invalid-params")
}

#[cfg(test)]
fn handle_request<V: TransactionVerifier>(node: &Node<V>, line: &[u8]) -> Vec<u8> {
    handle_request_cached(node, line, &mut ExplorerBlock::default())
}

fn handle_request_cached<V: TransactionVerifier>(
    node: &Node<V>,
    line: &[u8],
    cached: &mut ExplorerBlock,
) -> Vec<u8> {
    if line.len() > MAX_REQUEST {
        return error(Value::Null, "request-too-large");
    }
    let Ok(value) = serde_json::from_slice::<Value>(line) else {
        return error(Value::Null, "invalid-json");
    };
    let Some(object) = value.as_object() else {
        return error(Value::Null, "invalid-request");
    };
    let id = object.get("id").cloned().unwrap_or(Value::Null);
    if !(id.is_null() || id.is_string() || id.is_number()) {
        return error(Value::Null, "invalid-id");
    }
    let Some(method) = object.get("method").and_then(|value| value.as_str()) else {
        return error(id, "invalid-method");
    };
    let params = object.get("params");
    let result = match method {
        "status" => status(node),
        "block" => block(node, params),
        "block-transactions" => block_transactions(node, params),
        "explorer-hash" => explorer_hash(node, params),
        "explorer-transaction" => explorer_transaction(node, params, cached),
        "explorer-mempool" => explorer_mempool(node, params),
        "explorer-stats" => explorer_stats(node, cached),
        "transaction" => transaction(node, params),
        "mempool" => Ok(json!({"count": node.mempool().len()})),
        "peers" => Ok(json!({"count": node.peer_count()})),
        "candidates" => Ok(json!({
            "untrusted": true,
            "candidates": node.candidates().iter().map(|candidate| json!({
                "address": candidate.address.to_string(),
                "public_key": hex(&candidate.public_key),
            })).collect::<Vec<_>>(),
        })),
        "ping" => Ok(json!({"pong": true})),
        _ => return error(id, "unknown-method"),
    };
    match result {
        Ok(value) => response(id, value),
        Err(code) => error(id, code),
    }
}

fn status<V: TransactionVerifier>(node: &Node<V>) -> Result<Value, &'static str> {
    let chain = node.source().chain().map_err(|_| "unavailable")?;
    Ok(json!({
        "profile": hex(&chain.validation_profile()),
        "tip": hex(&chain.tip()),
        "height": chain.height().to_string(),
        "peers": node.peer_count(),
        "stopped": node.stopped(),
        "mempool_count": node.mempool().len(),
        "candidate_count": node.candidates().len(),
        "read_only": true,
    }))
}

fn block<V: TransactionVerifier>(node: &Node<V>, params: Option<&Value>) -> Result<Value, &'static str> {
    let id = params_id(params)?;
    let info = node
        .source()
        .block_info(&id)
        .map_err(|_| "unavailable")?
        .ok_or("not-found")?;
    Ok(json!({
        "height": info.height.to_string(),
        "parent": info.parent.map(|parent| hex(&parent)),
        "commitment": hex(&info.commitment),
    }))
}

fn block_transactions<V: TransactionVerifier>(
    node: &Node<V>,
    params: Option<&Value>,
) -> Result<Value, &'static str> {
    use monario_address::{Address, Network, Receiver};
    const MAX_IDS: usize = 24;
    const MAX_OUTPUTS: usize = 8;
    let id = params_id(params)?;
    let namespace = match params.and_then(|p| p.get("network")).and_then(Value::as_str) {
        Some("main") => Network::Main,
        Some("test") => Network::Test,
        Some("regtest") => Network::Regtest,
        _ => return Err("invalid-params"),
    };
    let source = node.source();
    let chain = source.chain().map_err(|_| "unavailable")?;
    let info = source.block_info(&id).map_err(|_| "unavailable")?.ok_or("not-found")?;
    if info.height == 0 {
        return Err("not-found");
    }
    let raw = source.authenticated_block_bytes(id).map_err(|_| "unavailable")?;
    let block = monario_chain::wire::decode(&raw, chain.limits(), chain.verifier())
        .map_err(|_| "unavailable")?;
    let ids = block.transactions.iter().take(MAX_IDS)
        .map(|bytes| monario_v6::transaction_id(bytes).map(|id| hex(&id)))
        .collect::<Result<Vec<_>, _>>().map_err(|_| "unavailable")?;
    let coinbase = block.transactions.first().ok_or("unavailable")?;
    let (output_count, outputs) = monario_v6::coinbase::transparent_outputs(coinbase, MAX_OUTPUTS)
        .map_err(|_| "unavailable")?;
    let outputs = outputs.into_iter().map(|(atoms, receiver)| {
        let address = receiver.map(|receiver| Address::new(namespace, Receiver::Transparent(receiver)).encode());
        json!({"atoms": atoms.to_string(), "address": address})
    }).collect::<Vec<_>>();
    Ok(json!({
        "header": {
            "timestamp": block.header.timestamp.to_string(),
            "version": block.header.version,
            "bits": format!("{:08x}", block.header.bits),
            "merkle_root": hex(&block.header.merkle_root),
            "size_bytes": raw.len(),
        },
        "transaction_count": block.transactions.len(),
        "ids": ids,
        "coinbase_output_count": output_count,
        "coinbase_outputs": outputs,
    }))
}

fn explorer_hash<V: TransactionVerifier>(
    node: &Node<V>,
    params: Option<&Value>,
) -> Result<Value, &'static str> {
    let height = params
        .and_then(|params| params.get("height"))
        .and_then(Value::as_str)
        .and_then(|height| height.parse::<u64>().ok())
        .ok_or("invalid-params")?;
    let chain = node.source().chain().map_err(|_| "unavailable")?;
    if height > chain.height() {
        return Err("not-found");
    }
    let id = chain.ancestor(chain.tip(), height).map_err(|_| "unavailable")?;
    Ok(json!({"id": hex(&id)}))
}

#[derive(Default)]
struct ExplorerBlock {
    block: Option<([u8; 32], monario_chain::Block)>,
    transaction: Option<(usize, monario_v6::PublicTransaction)>,
    /// Estimated network statistics are cheap but not free; one cached value per
    /// validated tip avoids recomputing on every poll from the same peer.
    stats: Option<([u8; 32], Value)>,
}

fn explorer_mempool<V: TransactionVerifier>(
    node: &Node<V>,
    params: Option<&Value>,
) -> Result<Value, &'static str> {
    let (offset, limit) = mempool_page_params(params)?;
    let chain = node.source().chain().map_err(|_| "unavailable")?;
    let pool = node.mempool();
    let count = pool.len();
    let entries = pool
        .relay_transactions(chain)
        .map_err(|_| "unavailable")?;
    Ok(mempool_page(
        entries.map(|(id, raw)| (id, raw.len())),
        count,
        offset,
        limit,
    ))
}

fn mempool_page_params(params: Option<&Value>) -> Result<(usize, usize), &'static str> {
    let (mut offset, mut limit) = (0u64, EXPLORER_MEMPOOL_DEFAULT_PAGE as u64);
    if let Some(value) = params {
        let object = value.as_object().ok_or("invalid-params")?;
        for key in object.keys() {
            match key.as_str() {
                "offset" => {
                    offset = object["offset"].as_u64().ok_or("invalid-params")?;
                }
                "limit" => {
                    limit = object["limit"].as_u64().ok_or("invalid-params")?;
                }
                _ => return Err("invalid-params"),
            }
        }
    }
    if offset > EXPLORER_MEMPOOL_MAX_OFFSET
        || !(1..=EXPLORER_MEMPOOL_MAX_PAGE as u64).contains(&limit)
    {
        return Err("invalid-params");
    }
    usize::try_from(offset)
        .ok()
        .zip(usize::try_from(limit).ok())
        .ok_or("invalid-params")
}

/// Only identifiers and encoded sizes leave the node. Amounts, addresses,
/// shielded ciphertexts, authorization data and raw bytes stay private.
fn mempool_page<I: Iterator<Item = ([u8; 32], usize)>>(
    entries: I,
    count: usize,
    offset: usize,
    limit: usize,
) -> Value {
    let transactions = entries
        .skip(offset)
        .take(limit)
        .map(|(id, size)| json!({"id": hex(&id), "size_bytes": size}))
        .collect::<Vec<_>>();
    let shown = transactions.len();
    json!({
        "unconfirmed": true,
        "status": "pending",
        "scope": "local-mempool-view",
        "count": count,
        "offset": offset,
        "limit": limit,
        "truncated": offset.saturating_add(shown) < count,
        "transactions": transactions,
        "note": "Unconfirmed. Local node mempool view; it is not consensus state and may change or disappear.",
    })
}

fn explorer_stats<V: TransactionVerifier>(
    node: &Node<V>,
    cached: &mut ExplorerBlock,
) -> Result<Value, &'static str> {
    let source = node.source();
    let chain = source.chain().map_err(|_| "unavailable")?;
    let tip = chain.tip();
    if let Some((cached_tip, value)) = &cached.stats
        && *cached_tip == tip
    {
        return Ok(value.clone());
    }
    let height = chain.height();
    let floor = source.history_floor().map_err(|_| "unavailable")?;
    let start_height = height
        .saturating_sub(EXPLORER_STATS_WINDOW)
        .max(floor)
        .max(1);
    let intervals = height.saturating_sub(start_height);
    let unavailable = |reason: &'static str| {
        json!({
            "estimated": true,
            "available": false,
            "reason": reason,
            "tip": hex(&tip),
            "height": height.to_string(),
            "sample_blocks": intervals.to_string(),
            "window_from_height": start_height.to_string(),
            "minimum_intervals": EXPLORER_STATS_MIN_INTERVALS,
            "note": "Not enough validated history for a bounded network estimate.",
        })
    };
    if intervals < EXPLORER_STATS_MIN_INTERVALS {
        let value = unavailable("insufficient-history");
        return Ok(value);
    }
    let Ok(start_id) = chain.ancestor(tip, start_height) else {
        let value = unavailable("insufficient-history");
        return Ok(value);
    };
    let Some(start_header) = source
        .indexed_header(start_id)
        .map_err(|_| "unavailable")?
    else {
        let value = unavailable("insufficient-history");
        return Ok(value);
    };
    let Some(tip_header) = source.indexed_header(tip).map_err(|_| "unavailable")? else {
        let value = unavailable("insufficient-history");
        return Ok(value);
    };
    let Some(seconds) = tip_header.timestamp.checked_sub(start_header.timestamp) else {
        let value = unavailable("no-elapsed-time");
        return Ok(value);
    };
    if seconds == 0 {
        let value = unavailable("no-elapsed-time");
        return Ok(value);
    }
    let window_work = if tip_header.work >= start_header.work {
        Some(tip_header.work.clone() - start_header.work.clone())
    } else {
        None
    };
    let Some(window_work) = window_work else {
        let value = unavailable("insufficient-work");
        return Ok(value);
    };
    if window_work.bits() == 0 {
        let value = unavailable("insufficient-work");
        return Ok(value);
    }
    // The tip block's own work equals its validated target's expected hashes.
    let difficulty = chain
        .ancestor(tip, height.saturating_sub(1))
        .ok()
        .and_then(|parent| source.indexed_header(parent).ok().flatten())
        .and_then(|parent| {
            (tip_header.work >= parent.work)
                .then(|| tip_header.work.clone() - parent.work.clone())
        })
        .filter(|work| work.bits() > 0);
    let Some(difficulty) = difficulty else {
        let value = unavailable("insufficient-work");
        return Ok(value);
    };
    let hashrate = window_work.clone() / seconds;
    let hashrate_text = hashrate.to_string();
    let hashrate_human = human_hashrate(&hashrate_text);
    let interval = format_milliseconds(seconds, intervals);
    let value = json!({
        "estimated": true,
        "available": true,
        "method": "validated-chainwork-over-header-time",
        "tip": hex(&tip),
        "height": height.to_string(),
        "window_from_height": start_height.to_string(),
        "sample_blocks": intervals.to_string(),
        "elapsed_seconds": seconds.to_string(),
        "minimum_intervals": EXPLORER_STATS_MIN_INTERVALS,
        "difficulty": difficulty.to_string(),
        "difficulty_scope": "expected-hashes-per-block",
        "average_block_interval_seconds": interval,
        "estimated_hashrate": hashrate_text,
        "estimated_hashrate_human": hashrate_human,
        "estimated_hashrate_unit": "hashes/second",
        "note": "Estimate from validated headers and cumulative chainwork, not a precise measurement.",
    });
    cached.stats = Some((tip, value.clone()));
    Ok(value)
}

fn format_milliseconds(seconds: u64, intervals: u64) -> String {
    if intervals == 0 {
        return "0.000".into();
    }
    let millis = u128::from(seconds) * 1_000 / u128::from(intervals);
    format!("{}.{:03}", millis / 1_000, millis % 1_000)
}

/// Stable presentation of an exact integer hash rate. Formatting only; the
/// estimate itself is always computed from validated chain state.
fn human_hashrate(decimal: &str) -> String {
    const UNITS: [&str; 7] = ["H/s", "kH/s", "MH/s", "GH/s", "TH/s", "PH/s", "EH/s"];
    let digits = decimal.trim_start_matches('0');
    let digits = if digits.is_empty() { "0" } else { digits };
    if digits.len() <= 3 {
        return format!("{digits} H/s");
    }
    let unit = ((digits.len() - 1) / 3).min(6);
    let whole_len = digits.len() - unit * 3;
    let fraction = digits[whole_len..whole_len + 2].trim_end_matches('0');
    let whole = &digits[..whole_len];
    if fraction.is_empty() {
        format!("{whole} {}", UNITS[unit])
    } else {
        format!("{whole}.{fraction} {}", UNITS[unit])
    }
}

fn explorer_transaction<V: TransactionVerifier>(
    node: &Node<V>,
    params: Option<&Value>,
    cached: &mut ExplorerBlock,
) -> Result<Value, &'static str> {
    use monario_address::{Address, Receiver};
    const PAGE: usize = 64;
    let id = params_id(params)?;
    let params = params.ok_or("invalid-params")?;
    let number = |name| {
        params.get(name).and_then(Value::as_u64)
            .and_then(|value| usize::try_from(value).ok())
            .ok_or("invalid-params")
    };
    let pos = number("position")?;
    let offset = number("offset")?;
    let network = match params.get("network").and_then(Value::as_str) {
        Some("main") => monario_address::Network::Main,
        Some("test") => monario_address::Network::Test,
        Some("regtest") => monario_address::Network::Regtest,
        _ => return Err("invalid-params"),
    };
    if cached.block.as_ref().is_none_or(|(hash, _)| *hash != id) {
        let source = node.source();
        let chain = source.chain().map_err(|_| "unavailable")?;
        let raw = source.authenticated_block_bytes(id).map_err(|_| "unavailable")?;
        let block = monario_chain::wire::decode(&raw, chain.limits(), chain.verifier())
            .map_err(|_| "unavailable")?;
        cached.block = Some((id, block));
        cached.transaction = None;
    }
    let (_, block) = cached.block.as_ref().ok_or("unavailable")?;
    let raw_tx = block.transactions.get(pos).ok_or("not-found")?;
    if cached.transaction.as_ref().is_none_or(|(position, _)| *position != pos) {
        let tx = monario_v6::public_transaction(raw_tx).map_err(|_| "unavailable")?;
        cached.transaction = Some((pos, tx));
    }
    let (_, tx) = cached.transaction.as_ref().ok_or("unavailable")?;
    if offset > tx.inputs.len().max(tx.outputs.len()) {
        return Err("invalid-params");
    }
    let inputs = tx.inputs.iter().skip(offset).take(PAGE).map(|point| {
        json!({"id": hex(&point.transaction), "n": point.index})
    }).collect::<Vec<_>>();
    let outputs = tx.outputs.iter().skip(offset).take(PAGE).map(|(atoms, receiver)| {
        let address = receiver.map(|r| Address::new(network, Receiver::Transparent(r)).encode());
        json!({"atoms": atoms.to_string(), "address": address})
    }).collect::<Vec<_>>();
    Ok(json!({
        "id": hex(&tx.id), "coinbase": tx.coinbase, "shielded": tx.shielded,
        "size_bytes": raw_tx.len(), "input_count": tx.inputs.len(), "output_count": tx.outputs.len(),
        "inputs": inputs, "outputs": outputs,
    }))
}

fn transaction<V: TransactionVerifier>(
    node: &Node<V>,
    params: Option<&Value>,
) -> Result<Value, &'static str> {
    let id = params_id(params)?;
    let confirmation = node
        .source()
        .transaction_confirmation(&id)
        .map_err(|_| "unavailable")?
        .ok_or("not-found")?;
    Ok(json!({
        "block": hex(&confirmation.block),
        "height": confirmation.height.to_string(),
        "depth": confirmation.depth.to_string(),
        "confirmation_scope": "transaction-effects-id",
    }))
}

#[cfg(test)]
mod tests;
