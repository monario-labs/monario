//! Real executable, offline commands only. Locate binaries at runtime: no build paths embedded.
use monario_node::transport::persistent::TrustedPeers;
use std::{
    ffi::OsStr,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};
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
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap()
    }
    #[cfg(not(unix))]
    {
        tempfile::tempdir().unwrap()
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
