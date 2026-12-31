//! Real executable, offline commands only. Locate binaries at runtime: no build paths embedded.
use monario_node::transport::persistent::TrustedPeers;
use std::{
    ffi::OsStr,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};
#[cfg(feature = "pq-testnet")]
use monario_node::transport::persistent::Checkpoint;
#[cfg(feature = "pq-testnet")]
use monario_node::transport::persistent::{IdentityDirectory, IdentityStore, Password};
#[cfg(feature = "pq-testnet")]
use monario_node::transport::{PqPeerTarget, PqTcpConfig, pq_tls};
#[cfg(feature = "pq-testnet")]
use std::{
    net::TcpListener,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
const SECRET: &[u8] = b"public cli integration password";
fn private_tempdir() -> tempfile::TempDir {
    let temp_root = std::env::temp_dir().canonicalize().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in(temp_root)
            .unwrap()
    }
    #[cfg(not(unix))]
    {
        tempfile::Builder::new().tempdir_in(temp_root).unwrap()
    }
}
fn binary() -> PathBuf {
    let test = std::env::current_exe().unwrap();
    let executable = test
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join(if cfg!(windows) {
            "monario-node.exe"
        } else {
            "monario-node"
        });
    assert!(executable.is_file());
    executable
}
fn run(args: &[&OsStr], password: bool) -> Output {
    let mut child = Command::new(binary())
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if password {
        let mut input = child.stdin.take().unwrap();
        input
            .write_all(&(SECRET.len() as u16).to_le_bytes())
            .unwrap();
        input.write_all(SECRET).unwrap();
    } else {
        drop(child.stdin.take());
    }
    child.wait_with_output().unwrap()
}
fn common<'a>(action: &'a str, root: &'a Path, profile: &'a str) -> Vec<&'a OsStr> {
    vec![
        OsStr::new(action),
        OsStr::new("--directory"),
        root.as_os_str(),
        OsStr::new("--profile"),
        OsStr::new(profile),
        OsStr::new("--password-stdin"),
    ]
}
#[test]
fn executable_help_and_errors_never_echo_arguments_or_enable_a_network() {
    let help = run(&[OsStr::new("--help")], false);
    assert!(help.status.success());
    assert!(help.stderr.is_empty());
    assert!(
        std::str::from_utf8(&help.stdout)
            .unwrap()
            .contains("--enable-network")
    );
    let bad = run(
        &[
            OsStr::new("run"),
            OsStr::new("--password"),
            OsStr::new("private-argument-must-not-be-echoed"),
        ],
        false,
    );
    assert!(!bad.status.success());
    assert!(bad.stdout.is_empty());
    assert_eq!(bad.stderr, b"error: invalid arguments; use --help\n");
    let dir = private_tempdir();
    let profile = "02".repeat(32);
    let key = "11".repeat(32);
    let mut args = common("run", dir.path(), &profile);
    args.extend([
        OsStr::new("--public-key"),
        OsStr::new(&key),
        OsStr::new("--revision"),
        OsStr::new("0"),
        OsStr::new("--manifest"),
        OsStr::new("node.json"),
    ]);
    let rejected = run(&args, false); // No --enable-network, rejected before files/passwords.
    assert!(!rejected.status.success());
    assert!(fs_empty(dir.path()));
}
fn fs_empty(root: &Path) -> bool {
    std::fs::read_dir(root).unwrap().next().is_none()
}

#[cfg(feature = "pq-testnet")]
struct NodeProcess(std::process::Child);

#[cfg(feature = "pq-testnet")]
impl Drop for NodeProcess {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[cfg(feature = "pq-testnet")]
fn create_pq_node(
    root: &Path,
    manifest_bytes: &[u8],
) -> (
    monario_node::transport::persistent::Checkpoint,
    [u8; 32],
    [u8; 32],
) {
    let (profile, manifest) = monario_node::cli::manifest::profile(manifest_bytes).unwrap();
    assert_eq!(
        profile,
        hex_bytes("b98e1a569780fb47a7ac68e284525da49e13267224eec5029b90a9970d989d18")
    );
    std::fs::write(root.join("node.json"), manifest_bytes).unwrap();
    let directory = IdentityDirectory::open(root).unwrap();
    let password = Password::from_bytes(SECRET).unwrap();
    let identity = IdentityStore::create(
        &directory,
        "node",
        &password,
        TrustedPeers::empty(profile),
    )
    .unwrap();
    let checkpoint = identity.checkpoint().unwrap();
    let pq_identity = identity.pq_identity().unwrap();
    let peer_id = pq_identity.peer_id();
    let fingerprint = pq_tls::certificate_fingerprint(pq_identity).unwrap();
    drop(identity);

    let chain_path = root.join(&manifest.file);
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
    let chain = monario_chain::storage::DurableChain::open(
        &chain_path,
        manifest.config,
        manifest.root,
        monario_v6::V6Verifier,
        now,
    )
    .unwrap();
    assert_eq!(chain.chain().unwrap().height(), 0);
    chain.checkpoint().unwrap();
    drop(chain);
    (checkpoint, peer_id, fingerprint)
}

#[cfg(feature = "pq-testnet")]
fn pq_runtime_manifest() -> Vec<u8> {
    let mut document: serde_json::Value =
        serde_json::from_str(&monario_node::cli::manifest::template().unwrap()).unwrap();
    document["consensus"] = serde_json::json!("pq-testnet-transparent-v2");
    document["chain_file"] = serde_json::json!("chain.sqlite");
    document["chain_id"] = serde_json::json!("02".repeat(32));
    document["root_id"] = serde_json::json!("03".repeat(32));
    document["root_commitment"] = serde_json::json!("04".repeat(32));
    document["root_timestamp"] = serde_json::json!(1_000);
    // Keep this disposable miner below the process-sync throughput so the
    // integration test measures transport convergence, not hash-loop speed.
    document["initial_bits"] = serde_json::json!(0x200f_ffffu32);
    document["pow_limit_bits"] = serde_json::json!(0x200f_ffffu32);
    serde_json::to_vec(&document).unwrap()
}

#[cfg(feature = "pq-testnet")]
fn create_pq_runtime_node(root: &Path, manifest_bytes: &[u8]) -> (Checkpoint, [u8; 32], [u8; 32]) {
    let (profile, manifest) = monario_node::cli::manifest::profile(manifest_bytes).unwrap();
    std::fs::write(root.join("node.json"), manifest_bytes).unwrap();
    let directory = IdentityDirectory::open(root).unwrap();
    let password = Password::from_bytes(SECRET).unwrap();
    let identity =
        IdentityStore::create(&directory, "node", &password, TrustedPeers::empty(profile)).unwrap();
    let checkpoint = identity.checkpoint().unwrap();
    let pq_identity = identity.pq_identity().unwrap();
    let peer_id = pq_identity.peer_id();
    let fingerprint = pq_tls::certificate_fingerprint(pq_identity).unwrap();
    drop(identity);

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let chain_profile =
        monario_node::cli::manifest::initialize(&root.join(&manifest.file), &manifest, now)
            .unwrap();
    assert_eq!(chain_profile, profile);
    (checkpoint, peer_id, fingerprint)
}

#[cfg(feature = "pq-testnet")]
fn spawn_pq_runtime_process(
    action: &str,
    root: &Path,
    checkpoint: Checkpoint,
    mining_address: Option<&str>,
) -> NodeProcess {
    let profile = encode_hex(&checkpoint.profile);
    let public_key = encode_hex(&checkpoint.public_key);
    let revision = checkpoint.revision.to_string();
    let mut args: Vec<std::ffi::OsString> = vec![
        action.into(),
        "--directory".into(),
        root.as_os_str().to_owned(),
        "--profile".into(),
        profile.into(),
        "--password-stdin".into(),
        "--public-key".into(),
        public_key.into(),
        "--revision".into(),
        revision.into(),
        "--manifest".into(),
        "node.json".into(),
        "--enable-network".into(),
        "--pq-config".into(),
        "pq-peers.json".into(),
        "--status-file".into(),
        "status.json".into(),
        "--stop-file".into(),
        "stop.stop".into(),
    ];
    if let Some(address) = mining_address {
        args.extend([
            "--enable-mining".into(),
            "--miner-address".into(),
            address.into(),
            "--miner-workers".into(),
            "1".into(),
            "--miner-network".into(),
            "test".into(),
        ]);
    }
    let mut child = Command::new(binary())
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::from(
            std::fs::File::create(root.join("stderr.log")).unwrap(),
        ))
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    input.write_all(&(SECRET.len() as u16).to_le_bytes()).unwrap();
    input.write_all(SECRET).unwrap();
    drop(input);
    NodeProcess(child)
}

#[cfg(feature = "pq-testnet")]
fn hex_bytes(value: &str) -> [u8; 32] {
    let mut result = [0; 32];
    for (index, pair) in value.as_bytes().chunks_exact(2).enumerate() {
        let digit = |byte: u8| if byte <= b'9' { byte - b'0' } else { byte - b'a' + 10 };
        result[index] = digit(pair[0]) * 16 + digit(pair[1]);
    }
    result
}

#[cfg(feature = "pq-testnet")]
fn encode_hex(value: &[u8]) -> String {
    value.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(feature = "pq-testnet")]
fn spawn_pq_miner(root: &Path, checkpoint: monario_node::transport::persistent::Checkpoint) -> NodeProcess {
    let profile = encode_hex(&checkpoint.profile);
    let args: Vec<std::ffi::OsString> = vec![
        "mine".into(),
        "--directory".into(),
        root.as_os_str().to_owned(),
        "--profile".into(),
        profile.into(),
        "--password-stdin".into(),
        "--public-key".into(),
        encode_hex(&checkpoint.public_key).into(),
        "--revision".into(),
        checkpoint.revision.to_string().into(),
        "--manifest".into(),
        "node.json".into(),
        "--enable-network".into(),
        "--enable-mining".into(),
        "--miner-address".into(),
        "testmont1qyqqqqgzqvzq2ps8pqys5zcvp58q7yq3zgfsxp6xum".into(),
        "--miner-workers".into(),
        "1".into(),
        "--miner-network".into(),
        "test".into(),
        "--pq-config".into(),
        "pq-peers.json".into(),
        "--status-file".into(),
        "status.json".into(),
        "--stop-file".into(),
        "stop.stop".into(),
    ];
    let mut child = Command::new(binary())
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    input.write_all(&(SECRET.len() as u16).to_le_bytes()).unwrap();
    input.write_all(SECRET).unwrap();
    drop(input);
    NodeProcess(child)
}

#[cfg(feature = "pq-testnet")]
#[test]
fn separate_pq_node_processes_connect_and_mining_stays_active() {
    let manifest_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../launch/testnet/node.json");
    let manifest_bytes = std::fs::read(manifest_path).unwrap();
    let left_dir = private_tempdir();
    let right_dir = private_tempdir();
    let (left_checkpoint, _left_peer, _left_fingerprint) =
        create_pq_node(left_dir.path(), &manifest_bytes);
    let (right_checkpoint, _right_peer, _right_fingerprint) =
        create_pq_node(right_dir.path(), &manifest_bytes);
    let left_reservation = TcpListener::bind("127.0.0.1:0").unwrap();
    let left_address = left_reservation.local_addr().unwrap();
    drop(left_reservation);
    drop(TcpListener::bind("127.0.0.1:0").unwrap());
    let profile = left_checkpoint.profile;
    let left_config = PqTcpConfig {
        consensus_profile: profile,
        listen: Some(left_address),
        connect: vec![],
    };
    let right_config = PqTcpConfig {
        consensus_profile: profile,
        listen: None,
        connect: vec![PqPeerTarget {
            address: left_address,
            peer_id: _left_peer,
            certificate_fingerprint: _left_fingerprint,
        }],
    };
    std::fs::write(
        left_dir.path().join("pq-peers.json"),
        left_config.document().unwrap(),
    )
    .unwrap();
    std::fs::write(
        right_dir.path().join("pq-peers.json"),
        right_config.document().unwrap(),
    )
    .unwrap();
    let left_args: Vec<std::ffi::OsString> = vec![
        "run".into(),
        "--directory".into(),
        left_dir.path().as_os_str().to_owned(),
        "--profile".into(),
        encode_hex(&profile).into(),
        "--password-stdin".into(),
        "--public-key".into(),
        encode_hex(&left_checkpoint.public_key).into(),
        "--revision".into(),
        left_checkpoint.revision.to_string().into(),
        "--manifest".into(),
        "node.json".into(),
        "--enable-network".into(),
        "--pq-config".into(),
        "pq-peers.json".into(),
        "--status-file".into(),
        "status.json".into(),
        "--stop-file".into(),
        "stop.stop".into(),
    ];
    let mut left_child = Command::new(binary())
        .args(left_args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut left_input = left_child.stdin.take().unwrap();
    left_input
        .write_all(&(SECRET.len() as u16).to_le_bytes())
        .unwrap();
    left_input.write_all(SECRET).unwrap();
    drop(left_input);
    let mut left = NodeProcess(left_child);
    let mut right = spawn_pq_miner(right_dir.path(), right_checkpoint);

    let deadline = Instant::now() + Duration::from_secs(30);
    let (left_status, right_status) = loop {
        for process in [&mut left, &mut right] {
            if let Some(status) = process.0.try_wait().unwrap() {
                panic!("PQ node exited early ({status})");
            }
        }
        let read_status = |root: &Path| {
            std::fs::read(root.join("status.json"))
                .ok()
                .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
        };
        let left_status = read_status(left_dir.path());
        let right_status = read_status(right_dir.path());
        if let (Some(left_status), Some(right_status)) = (&left_status, &right_status)
            && left_status["peers"].as_u64() == Some(1)
            && right_status["peers"].as_u64() == Some(1)
            && right_status["mining"]["workers"].as_u64() == Some(1)
        {
            break (left_status.clone(), right_status.clone());
        }
        assert!(
            Instant::now() < deadline,
            "PQ process handshake/miner timeout; left={left_status:?}, right={right_status:?}"
        );
        std::thread::sleep(Duration::from_millis(100));
    };
    assert_eq!(left_status["profile"], encode_hex(&profile));
    assert_eq!(right_status["profile"], encode_hex(&profile));
    assert_eq!(right_status["height"], "0");

    std::fs::write(left_dir.path().join("stop.stop"), b"stop").unwrap();
    std::fs::write(right_dir.path().join("stop.stop"), b"stop").unwrap();
    for process in [&mut left, &mut right] {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(status) = process.0.try_wait().unwrap() {
                assert!(status.success());
                break;
            }
            assert!(Instant::now() < deadline, "PQ node did not stop cleanly");
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

#[cfg(feature = "pq-testnet")]
#[test]
fn executable_pq_consensus_processes_sync_a_mined_block_over_pq_transport() {
    if monario_randomx::mining_worker_limit() == 0 {
        eprintln!(
            "skipping PQ mining integration because the live local memory budget cannot safely fit one RandomX worker"
        );
        return;
    }
    sync_pq_executables(pq_runtime_manifest());
}

#[cfg(feature = "pq-shielded-testnet")]
#[test]
#[ignore = "requires a pinned proof verifier beside monario-node"]
fn executable_pq_shielded_v5_sync() {
    let template = pq_runtime_manifest();
    let v5 = String::from_utf8(template.clone())
        .unwrap()
        .replace("pq-testnet-transparent-v2", "pq-testnet-shielded-v5")
        .into_bytes();
    assert_ne!(
        monario_node::cli::manifest::profile(&template).unwrap().0,
        monario_node::cli::manifest::profile(&v5).unwrap().0
    );
    sync_pq_executables(v5);
}

#[cfg(feature = "pq-testnet")]
fn sync_pq_executables(manifest_bytes: Vec<u8>) {
    let left_dir = private_tempdir();
    let right_dir = private_tempdir();
    let (left_checkpoint, left_peer, left_fingerprint) =
        create_pq_runtime_node(left_dir.path(), &manifest_bytes);
    let (right_checkpoint, _right_peer, _right_fingerprint) =
        create_pq_runtime_node(right_dir.path(), &manifest_bytes);
    let profile = left_checkpoint.profile;
    assert_eq!(right_checkpoint.profile, profile);

    let reservation = TcpListener::bind("127.0.0.1:0").unwrap();
    let listen = reservation.local_addr().unwrap();
    drop(reservation);
    std::fs::write(
        left_dir.path().join("pq-peers.json"),
        PqTcpConfig {
            consensus_profile: profile,
            listen: Some(listen),
            connect: Vec::new(),
        }
        .document()
        .unwrap(),
    )
    .unwrap();
    std::fs::write(
        right_dir.path().join("pq-peers.json"),
        PqTcpConfig {
            consensus_profile: profile,
            listen: None,
            connect: vec![PqPeerTarget {
                address: listen,
                peer_id: left_peer,
                certificate_fingerprint: left_fingerprint,
            }],
        }
        .document()
        .unwrap(),
    )
    .unwrap();

    let payout =
        monario_address::pq::PqAddress::new(monario_address::Network::Test, profile, [0x95; 48])
            .unwrap()
            .encode();
    let mut left = spawn_pq_runtime_process("run", left_dir.path(), left_checkpoint, None);
    let mut right =
        spawn_pq_runtime_process("mine", right_dir.path(), right_checkpoint, Some(&payout));

    let deadline = Instant::now() + Duration::from_secs(90);
    let (left_status, right_status) = loop {
        for (process, action, root) in [
            (&mut left, "run", left_dir.path()),
            (&mut right, "mine", right_dir.path()),
        ] {
            if let Some(status) = process.0.try_wait().unwrap() {
                let stderr = std::fs::read_to_string(root.join("stderr.log")).unwrap();
                panic!("PQ executable {action} exited early ({status}): {stderr}");
            }
        }
        let read_status = |root: &Path| {
            std::fs::read(root.join("status.json"))
                .ok()
                .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
        };
        let left_status = read_status(left_dir.path());
        let right_status = read_status(right_dir.path());
        if let (Some(left_status), Some(right_status)) = (&left_status, &right_status)
            && left_status["height"]
                .as_str()
                .and_then(|height| height.parse::<u64>().ok())
                .is_some_and(|height| height >= 1)
            && right_status["height"]
                .as_str()
                .and_then(|height| height.parse::<u64>().ok())
                .is_some_and(|height| height >= 1)
            && left_status["peers"].as_u64() == Some(1)
            && right_status["peers"].as_u64() == Some(1)
            && right_status["mining"]["workers"].as_u64() == Some(1)
            && left_status["tip"] == right_status["tip"]
        {
            break (left_status.clone(), right_status.clone());
        }
        assert!(
            Instant::now() < deadline,
            "PQ executable nodes did not converge: left={left_status:?}, right={right_status:?}"
        );
        std::thread::sleep(Duration::from_millis(100));
    };
    assert_eq!(left_status["profile"], encode_hex(&profile));
    assert_eq!(right_status["profile"], encode_hex(&profile));
    assert_eq!(left_status["tip"], right_status["tip"]);
    assert_eq!(right_status["mining"]["workers"].as_u64(), Some(1));

    std::fs::write(left_dir.path().join("stop.stop"), b"stop").unwrap();
    std::fs::write(right_dir.path().join("stop.stop"), b"stop").unwrap();
    for process in [&mut left, &mut right] {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            if let Some(status) = process.0.try_wait().unwrap() {
                assert!(
                    status.success(),
                    "PQ executable failed to stop cleanly: {status}"
                );
                break;
            }
            assert!(
                Instant::now() < deadline,
                "PQ executable did not stop cleanly"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

#[cfg(feature = "pq-testnet")]
fn pq_consensus_config() -> (monario_chain::Config, monario_chain::Root) {
    (
        monario_chain::Config {
            chain_id: [2; 32],
            initial_bits: 0x207f_ffff,
            pow_limit_bits: 0x207f_ffff,
            half_life_seconds: 3600,
            asert_from_first_block: false,
            seed_interval: 1 << 20,
            seed_lag: 2,
            coinbase_maturity: 2,
            max_future_seconds: 120,
            retained_blocks: 1000,
            limits: monario_chain::Limits {
                block_bytes: 100_000,
                transaction_bytes: 100_000,
                transactions: 100,
                inputs_per_transaction: 100,
                outputs_per_transaction: 100,
                script_bytes: 1000,
            },
        },
        monario_chain::Root {
            id: [3; 32],
            timestamp: 1000,
            commitment: [4; 32],
        },
    )
}

#[cfg(feature = "pq-testnet")]
fn run_pq_consensus_child() {
    use monario_node::{
        Node,
        mining::{self, cpu},
        transport::{PqTcpConfig, persistent::*},
    };
    use std::{
        path::PathBuf,
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        time::{SystemTime, UNIX_EPOCH},
    };

    let role = std::env::var("MONARIO_PQ_CONSENSUS_ROLE").unwrap();
    let root_path = PathBuf::from(std::env::var_os("MONARIO_PQ_CONSENSUS_DIR").unwrap());
    let profile = hex_bytes(&std::env::var("MONARIO_PQ_CONSENSUS_PROFILE").unwrap());
    let checkpoint = Checkpoint {
        profile,
        public_key: hex_bytes(&std::env::var("MONARIO_PQ_CONSENSUS_PUBLIC_KEY").unwrap()),
        revision: std::env::var("MONARIO_PQ_CONSENSUS_REVISION")
            .unwrap()
            .parse()
            .unwrap(),
    };
    let directory = IdentityDirectory::open(&root_path).unwrap();
    let password = Password::from_bytes(SECRET).unwrap();
    let identity = IdentityStore::open(&directory, "node", &password, checkpoint).unwrap();
    let transport = PqTcpConfig::parse(
        &std::fs::read(root_path.join("pq-peers.json")).unwrap(),
        profile,
    )
    .unwrap();
    let driver = identity.into_pq_driver(transport).unwrap();
    let (config, root) = pq_consensus_config();
    let verifier = monario_pq_consensus::transaction_auth::TestnetVerifier::new(profile).unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let store = monario_chain::storage::DurableChain::open(
        &root_path.join("chain.sqlite"),
        config,
        root,
        verifier,
        now,
    )
    .unwrap();
    let mut node = Node::new(
        store,
        monario_node::Limits {
            peers: 4,
            receive_bytes: 500_000,
            send_bytes: 300_000,
            messages_per_window: 128,
            bytes_per_window: 200_000,
            tx_checks_per_window: 16,
        },
        monario_chain::mempool::Limits {
            transactions: 100,
            bytes: 1_000_000,
            inputs: 1000,
            minimum_fee: monario_monetary::Amount::ZERO,
        },
    )
    .unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let tick_stop = Arc::clone(&stop);
    let status_path = root_path.join("pq-status.json");
    let stop_path = root_path.join("stop.stop");
    let mut mined = false;
    driver
        .run_with(&mut node, &stop, |node, clock| {
            let height = node
                .source()
                .chain()
                .map_err(|_| monario_node::Error::Storage)?
                .height();
            if role == "miner" && !mined && height == 0 {
                let work = node
                    .prepare_work_with_coinbase(clock.unix_seconds, clock, 0, |plan| {
                        monario_pq_consensus::transaction_auth::encode_coinbase(
                            plan.height,
                            plan.miner_maximum.atoms(),
                            [0x95; 48],
                        )
                        .map_err(|_| monario_chain::Error::Coinbase)
                    })
                    .map_err(|_| monario_node::Error::Mining)?
                    .work;
                let mut miner = cpu::Miner::new(
                    &work,
                    0,
                    4096,
                    monario_randomx::Mode::Interpreter,
                )
                .map_err(|_| monario_node::Error::Mining)?;
                let nonce = match miner
                    .search_batch(4096, &tick_stop)
                    .map_err(|_| monario_node::Error::Mining)?
                {
                    mining::cpu::Batch::Found(solution) => solution.nonce,
                    mining::cpu::Batch::Exhausted
                    | mining::cpu::Batch::Pending
                    | mining::cpu::Batch::Cancelled => return Err(monario_node::Error::Mining),
                };
                node.submit_work(&work, nonce, clock)
                    .map_err(|_| monario_node::Error::Mining)?;
                mined = true;
            }
            let height = node
                .source()
                .chain()
                .map_err(|_| monario_node::Error::Storage)?
                .height();
            let status = serde_json::to_vec(&serde_json::json!({
                "profile": encode_hex(&profile),
                "height": height,
                "peers": node.peer_count(),
                "mined": mined,
            }))
            .map_err(|_| monario_node::Error::Io)?;
            std::fs::write(&status_path, status).map_err(|_| monario_node::Error::Io)?;
            if stop_path.is_file() {
                tick_stop.store(true, Ordering::Release);
            }
            Ok(())
        })
        .unwrap();
}

#[cfg(feature = "pq-testnet")]
#[test]
fn separate_pq_consensus_processes_sync_a_mined_block() {
    use monario_node::transport::{PqPeerTarget, PqTcpConfig, pq_tls};
    use std::{
        process::{Child, Stdio},
        time::{Duration, Instant},
    };

    if std::env::var_os("MONARIO_PQ_CONSENSUS_ROLE").is_some() {
        run_pq_consensus_child();
        return;
    }

    let left_dir = private_tempdir();
    let right_dir = private_tempdir();
    let (config, root) = pq_consensus_config();
    let mut profile = None;
    for directory in [left_dir.path(), right_dir.path()] {
        let placeholder =
            monario_pq_consensus::transaction_auth::TestnetVerifier::new([9; 32]).unwrap();
        let chain = monario_chain::storage::DurableChain::open(
            &directory.join("chain.sqlite"),
            config.clone(),
            root,
            placeholder,
            1_000_000,
        )
        .unwrap();
        let current = chain.chain().unwrap().validation_profile();
        assert!(profile.is_none_or(|profile| profile == current));
        profile = Some(current);
        drop(chain);
    }
    let profile = profile.unwrap();
    let mut checkpoints = Vec::new();
    let mut peer_pins = Vec::new();
    for directory in [left_dir.path(), right_dir.path()] {
        let identity_directory = IdentityDirectory::open(directory).unwrap();
        let password = Password::from_bytes(SECRET).unwrap();
        let identity = IdentityStore::create(
            &identity_directory,
            "node",
            &password,
            TrustedPeers::empty(profile),
        )
        .unwrap();
        let checkpoint = identity.checkpoint().unwrap();
        let pq_identity = identity.pq_identity().unwrap();
        peer_pins.push((
            pq_identity.peer_id(),
            pq_tls::certificate_fingerprint(pq_identity).unwrap(),
        ));
        checkpoints.push(checkpoint);
    }
    let reservation = TcpListener::bind("127.0.0.1:0").unwrap();
    let listen = reservation.local_addr().unwrap();
    drop(reservation);
    std::fs::write(
        left_dir.path().join("pq-peers.json"),
        PqTcpConfig {
            consensus_profile: profile,
            listen: Some(listen),
            connect: Vec::new(),
        }
        .document()
        .unwrap(),
    )
    .unwrap();
    std::fs::write(
        right_dir.path().join("pq-peers.json"),
        PqTcpConfig {
            consensus_profile: profile,
            listen: None,
            connect: vec![PqPeerTarget {
                address: listen,
                peer_id: peer_pins[0].0,
                certificate_fingerprint: peer_pins[0].1,
            }],
        }
        .document()
        .unwrap(),
    )
    .unwrap();

    fn spawn(role: &str, directory: &Path, checkpoint: Checkpoint) -> Child {
        Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "separate_pq_consensus_processes_sync_a_mined_block",
                "--nocapture",
            ])
            .env("MONARIO_PQ_CONSENSUS_ROLE", role)
            .env("MONARIO_PQ_CONSENSUS_DIR", directory)
            .env(
                "MONARIO_PQ_CONSENSUS_PROFILE",
                encode_hex(&checkpoint.profile),
            )
            .env(
                "MONARIO_PQ_CONSENSUS_PUBLIC_KEY",
                encode_hex(&checkpoint.public_key),
            )
            .env(
                "MONARIO_PQ_CONSENSUS_REVISION",
                checkpoint.revision.to_string(),
            )
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap()
    }
    let mut left = NodeProcess(spawn("listener", left_dir.path(), checkpoints[0]));
    let mut right = NodeProcess(spawn("miner", right_dir.path(), checkpoints[1]));
    let deadline = Instant::now() + Duration::from_secs(45);
    let ready = loop {
        for process in [&mut left.0, &mut right.0] {
            if let Some(status) = process.try_wait().unwrap() {
                panic!("PQ consensus child exited early: {status}");
            }
        }
        let read = |directory: &Path| {
            std::fs::read(directory.join("pq-status.json"))
                .ok()
                .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
        };
        let left_status = read(left_dir.path());
        let right_status = read(right_dir.path());
        if let (Some(left_status), Some(right_status)) = (&left_status, &right_status)
            && left_status["height"].as_u64() == Some(1)
            && right_status["height"].as_u64() == Some(1)
            && left_status["peers"].as_u64() == Some(1)
            && right_status["peers"].as_u64() == Some(1)
            && right_status["mined"].as_bool() == Some(true)
        {
            break (left_status.clone(), right_status.clone());
        }
        assert!(
            Instant::now() < deadline,
            "separate PQ consensus nodes did not converge: left={left_status:?}, right={right_status:?}"
        );
        std::thread::sleep(Duration::from_millis(100));
    };
    assert_eq!(ready.0["profile"], encode_hex(&profile));
    assert_eq!(ready.1["profile"], encode_hex(&profile));
    std::fs::write(left_dir.path().join("stop.stop"), b"stop").unwrap();
    std::fs::write(right_dir.path().join("stop.stop"), b"stop").unwrap();
    for process in [&mut left.0, &mut right.0] {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(status) = process.try_wait().unwrap() {
                assert!(status.success(), "PQ consensus child failed: {status}");
                break;
            }
            assert!(
                Instant::now() < deadline,
                "PQ consensus child did not stop cleanly"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

#[test]
fn executable_offline_identity_receipt_reopens_without_exposing_secrets() {
    let dir = private_tempdir();
    let profile = "02".repeat(32);
    std::fs::write(
        dir.path().join("peers.json"),
        TrustedPeers::empty([2; 32]).document().unwrap(),
    )
    .unwrap();
    let mut create = common("identity-create", dir.path(), &profile);
    create.extend([OsStr::new("--peers"), OsStr::new("peers.json")]);
    let created = run(&create, true);
    assert!(
        created.status.success(),
        "{}",
        String::from_utf8_lossy(&created.stderr)
    );
    let receipt: serde_json::Value = serde_json::from_slice(&created.stdout).unwrap();
    assert_eq!(receipt["revision"], 0);
    assert_eq!(receipt["profile"], profile);
    let key = receipt["public_key"].as_str().unwrap();
    let mut info = common("identity-info", dir.path(), &profile);
    info.extend([
        OsStr::new("--public-key"),
        OsStr::new(key),
        OsStr::new("--revision"),
        OsStr::new("0"),
    ]);
    let opened = run(&info, true);
    assert!(opened.status.success());
    #[cfg(feature = "pq-testnet")]
    {
        let info: serde_json::Value = serde_json::from_slice(&opened.stdout).unwrap();
        assert_eq!(info["pq_transport"]["peer_id"].as_str().unwrap().len(), 64);
        assert_eq!(info["pq_transport"]["certificate_fingerprint"].as_str().unwrap().len(), 64);
    }
    #[cfg(not(feature = "pq-testnet"))]
    assert_eq!(opened.stdout, created.stdout);
    let exists = run(&create, true);
    assert!(!exists.status.success());
    assert!(exists.stdout.is_empty());
    for bytes in [
        &created.stdout,
        &created.stderr,
        &opened.stdout,
        &exists.stderr,
        &std::fs::read(dir.path().join("node.monp")).unwrap(),
    ] {
        assert!(!bytes.windows(SECRET.len()).any(|w| w == SECRET));
    }
}
