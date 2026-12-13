#![cfg(windows)]

#[test]
fn worker_cannot_read_host_manifest_or_contact_a_local_service() {
    use std::{
        io::Write,
        net::TcpListener,
        process::{Command, Stdio},
    };
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
    std::fs::File::open(&path).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_spend-membership"))
        .arg("--isolation-probe")
        .env_clear()
        .env("SystemRoot", std::env::var_os("SystemRoot").unwrap())
        .env("LOCALAPPDATA", std::env::var_os("LOCALAPPDATA").unwrap())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    writeln!(
        child.stdin.take().unwrap(),
        "{}\n{}",
        path.display(),
        listener.local_addr().unwrap().port()
    )
    .unwrap();
    let result = child.wait_with_output().unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(result.stdout, b"restricted\n");
}
