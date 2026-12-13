//! Headless GUI actions against separate wallet and node executables.
use super::*;
use monario_node::{
    cli::manifest,
    submission::Inbox,
    transport::persistent::{IdentityDirectory, IdentityStore, Password, TrustedPeers},
};
use std::{
    fs,
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};

#[test]
#[ignore = "requires the matching node, wallet and pinned prover in target/debug"]
fn pq_gui_payments() {
    let root = tempfile::tempdir().unwrap();
    let exe = std::env::current_exe().unwrap();
    let bin = exe.parent().unwrap().parent().unwrap();
    let mut cmd = Command::new(&exe);
    for program in [backend::Program::Node, backend::Program::Wallet] {
        cmd.env(
            program.env_var(),
            bin.join(format!(
                "{}{}",
                program.binary(),
                std::env::consts::EXE_SUFFIX
            )),
        );
    }
    for name in [
        "APPDATA",
        "LOCALAPPDATA",
        "HOME",
        "XDG_CONFIG_HOME",
        "XDG_DATA_HOME",
    ] {
        cmd.env(name, root.path());
    }
    cmd.env("MONARIO_GUI_FIXTURE", root.path()).args([
        "--exact",
        "app::payments_test::pq_gui_child",
        "--ignored",
        "--nocapture",
    ]);
    assert!(cmd.status().unwrap().success());
    assert!(root.path().join("passed").is_file());
}

fn finish(app: &mut GuiApp) {
    let start = Instant::now();
    while app.busy > 0 {
        assert!(
            start.elapsed() < Duration::from_secs(300),
            "wallet operation timed out"
        );
        std::thread::sleep(Duration::from_millis(100));
        app.drain_jobs();
    }
    if let Some(b) = &app.banner
        && matches!(b.level, Level::Error)
    {
        panic!("{}", b.text);
    }
}

fn height(app: &mut GuiApp) -> u64 {
    let node = app.node.as_ref().unwrap();
    assert!(node.stderr_tail().is_empty(), "{}", node.stderr_tail());
    app.node_status = node.status().ok();
    app.node_status
        .as_ref()
        .map_or(0, |s| s.height.parse().unwrap())
}

#[test]
#[ignore = "only started by the isolated parent test"]
fn pq_gui_child() {
    let Some(path) = std::env::var_os("MONARIO_GUI_FIXTURE") else {
        return;
    };
    let root = std::path::PathBuf::from(path);
    assert!(state::config_path().unwrap().starts_with(&root));
    let dir = tempfile::tempdir_in(&root).unwrap();
    let root_dir = dir.path();
    let directory = root_dir.display().to_string();
    let mut doc: serde_json::Value = serde_json::from_str(&manifest::template().unwrap()).unwrap();
    doc["consensus"] = "pq-testnet-shielded-v5".into();
    doc["chain_file"] = "chain.sqlite".into();
    for (i, name) in ["chain_id", "root_id", "root_commitment"]
        .iter()
        .enumerate()
    {
        doc[*name] = format!("{:02x}", i + 1).repeat(32).into();
    }
    doc["root_timestamp"] = (SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        - 60)
        .into();
    doc["initial_bits"] = 0x201fffffu32.into();
    doc["pow_limit_bits"] = 0x207fffffu32.into();
    let bytes = serde_json::to_vec(&doc).unwrap();
    let (profile, manifest) = manifest::profile(&bytes).unwrap();
    fs::write(root_dir.join("node.json"), bytes).unwrap();
    let maturity = manifest.config.coinbase_maturity;
    manifest::initialize(
        &root_dir.join(&manifest.file),
        &manifest,
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap();
    let pw = Zeroizing::new("disposable gui payment fixture".to_string());
    let identity = IdentityStore::create(
        &IdentityDirectory::open(root_dir).unwrap(),
        "node",
        &Password::from_bytes(pw.as_bytes()).unwrap(),
        TrustedPeers::empty(profile),
    )
    .unwrap();
    let cp = identity.checkpoint().unwrap();
    drop(identity);
    Inbox::create(root_dir, "wallet", profile, cp.public_key).unwrap();
    let hex = |bytes: &[u8]| bytes.iter().map(|v| format!("{v:02x}")).collect::<String>();
    let profile = hex(&profile);
    let public_key = hex(&cp.public_key);
    let receipt = backend::run_json(
        &backend::wallet_create(&directory, "fixture", Network::Test, &pw).unwrap(),
    )
    .unwrap();
    let (wallet_id, revision) = backend::checkpoint_of(&receipt).unwrap();
    let mut app = GuiApp::from_state(PersistedState::default());
    app.state.wallet = Some(WalletRef {
        network: Network::Test,
        name: "fixture".into(),
        wallet_id,
        revision,
        directory: directory.clone(),
    });
    app.state.source = ChainSource {
        directory: directory.clone(),
        profile: profile.clone(),
        manifest: "node.json".into(),
        external: 2,
        internal: 2,
        ..Default::default()
    };
    app.state.node = Some(backend::NodeRef {
        directory: directory.clone(),
        profile: profile.clone(),
        public_key: public_key.clone(),
        revision: cp.revision,
    });
    app.state.inbox = "wallet".into();
    app.unlocked = true;
    app.password = pw.clone();
    app.new_address(backend::AddressKind::Transparent);
    finish(&mut app);
    let payout = app.last_generated_address.take().unwrap().address;
    app.new_address(backend::AddressKind::Private);
    finish(&mut app);
    let private = app.last_generated_address.take().unwrap().address;
    let rev = cp.revision.to_string();
    let args = [
        "mine",
        "--directory",
        &directory,
        "--profile",
        &profile,
        "--public-key",
        &public_key,
        "--revision",
        &rev,
        "--password-stdin",
        "--manifest",
        "node.json",
        "--enable-mining",
        "--miner-address",
        &payout,
        "--miner-workers",
        "1",
        "--miner-network",
        "test",
        "--miner-secure-jit",
        "--submission-inbox",
        "wallet",
        "--stop-file",
        "stop.stop",
        "--status-file",
        "status.json",
    ];
    let spec = CommandSpec::new(
        backend::Program::Node,
        args.iter().map(|a| a.to_string()).collect(),
    )
    .with_secrets(vec![pw]);
    app.node = Some(
        ManagedNode::launch(backend::NodeLaunch {
            spec,
            status_path: root_dir.join("status.json"),
            stop_path: root_dir.join("stop.stop"),
        })
        .unwrap(),
    );
    let start = Instant::now();
    let mut last = 0;
    while height(&mut app) < maturity + 1 {
        assert!(
            start.elapsed() < Duration::from_secs(900),
            "mining timed out at {last}"
        );
        let h = height(&mut app);
        if h >= last + 20 || (h > 0 && last == 0) {
            last = h;
            eprintln!("Mined {h} at {:?}", start.elapsed());
        }
        std::thread::sleep(Duration::from_millis(300));
    }
    for (shielded, to, amount, expected) in [
        (false, &private, 1000, 1000),
        (false, &payout, 50, 1000),
        (true, &private, 500, 999),
        (true, &payout, 998, 0),
    ] {
        if app.balance.is_none() {
            app.refresh_balance();
            finish(&mut app);
        }
        let before = height(&mut app);
        eprintln!("GUI payment at {before}, amount {amount} atoms");
        app.set_send_mode(if shielded {
            backend::FundingPool::Shielded
        } else {
            backend::FundingPool::Transparent
        });
        app.send_address = to.clone();
        app.send_fee = backend::format_monar(1);
        app.send_amount = backend::format_monar(amount);
        app.send_expiry = "100".into();
        app.construct_payment();
        finish(&mut app);
        assert!(app.send_submitted);
        let tx = app.construct.as_ref().unwrap().transaction_id.clone();
        let sent = Instant::now();
        loop {
            assert!(
                sent.elapsed() < Duration::from_secs(400),
                "confirmation timed out"
            );
            std::thread::sleep(Duration::from_secs(2));
            if height(&mut app) <= before {
                continue;
            }
            app.refresh_balance();
            finish(&mut app);
            let balance = app.balance.as_ref().unwrap();
            if balance
                .receipts
                .iter()
                .any(|receipt| receipt.transaction == tx)
            {
                assert_eq!(balance.private, expected);
                eprintln!(
                    "Confirmed at {} with {} private atoms",
                    balance.height, expected
                );
                break;
            }
        }
        app.new_payment();
        finish(&mut app);
    }
    app.node.take().unwrap().stop(Duration::from_secs(15));
    fs::write(root.join("passed"), b"ok").unwrap();
}
