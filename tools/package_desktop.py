"""Build and package the native Monario testnet desktop preview."""
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import gzip
import json
import os
import plistlib
import re
import secrets
import struct
import subprocess
import sys
import tarfile
import tempfile
import zipfile


def verify_package(read, bin_dir, platform):
    """Run offline checks against the exact archived binaries and configuration."""
    def run(args, cwd, *, stdin=None):
        result = subprocess.run(args, cwd=cwd, input=stdin, capture_output=True, check=False, timeout=30)
        if result.returncode != 0:
            raise SystemExit("Desktop package smoke check failed")
        return result.stdout

    with tempfile.TemporaryDirectory(prefix="monario-check-") as directory:
        root = Path(directory)
        tools = []
        suffix = ".exe" if platform.startswith("windows") else ""
        for tool in ("monario-wallet-gui", "monario-wallet", "monario-node", "monario-launch"):
            name = tool + suffix
            path = root / name
            path.write_bytes(read(bin_dir + name))
            path.chmod(0o755)
            if platform.startswith("macos"):
                arch = platform.removeprefix("macos-")
                if run(["/usr/bin/lipo", "-archs", path], root).strip() != arch.encode("ascii"):
                    raise SystemExit(f"Unexpected Mach-O architecture for {name}")
            tools.append(path)
        _, wallet, node, launch = tools
        for name in ("root.json", "node.json", "root-commitment.txt", "bootstrap.json"):
            (root / name).write_bytes(read(f"testnet/{name}"))
        root_check = json.loads(run([launch, "root-check", "root.json", "node.json"], root))
        manifest_check = json.loads(run([launch, "check", "node.json", "--strict"], root))
        bootstrap = json.loads(run([launch, "bootstrap-check", "testnet", "--bundled", "node.json"], root))
        archived = json.loads(run([launch, "bootstrap-check", "testnet", "bootstrap.json", "node.json"], root))
        commitment = sha256((root / "root-commitment.txt").read_bytes()).hexdigest()
        if (root_check.get("manifest_checked") is not True
                or root_check.get("root_commitment") != commitment
                or root_check.get("manifest_profile") != manifest_check.get("profile")
                or bootstrap.get("profile") != manifest_check.get("profile")
                or archived != bootstrap
                or root_check.get("network_started") is not False
                or manifest_check.get("network_started") is not False
                or bootstrap.get("network_started") is not False):
            raise SystemExit("Desktop package testnet configuration failed verification")
        run([wallet, "--version"], root)
        run([node, "--version"], root)
        password = secrets.token_hex(32).encode("ascii")
        frame = len(password).to_bytes(2, "little") + password
        wallet_args = ["--directory", ".", "--name", "package-smoke", "--network", "test", "--password-stdin"]
        created = json.loads(run([wallet, "create", *wallet_args], root, stdin=frame * 2))
        wallet_id = created.get("wallet_id", "")
        expected = {"wallet_id": wallet_id, "network": "test", "revision": "0", "recovery_required": False}
        if not re.fullmatch(r"[a-f0-9]{32}", wallet_id) or created != expected:
            raise SystemExit("Desktop package wallet creation receipt failed verification")
        for kind, prefix, revision in (("transparent", "testmont1", "1"), ("private", "testmonz1", "2")):
            selector = ["--wallet-id", wallet_id, "--revision", expected["revision"]]
            opened = json.loads(run([wallet, "info", *wallet_args, *selector], root, stdin=frame))
            if opened != expected:
                raise SystemExit("Desktop package wallet reopen receipt failed verification")
            issued = json.loads(run([wallet, "address", *wallet_args, *selector, "--type", kind, "--account", "0"],
                                    root, stdin=frame))
            expected["revision"] = revision
            if issued.get("checkpoint") != expected or not issued.get("address", "").startswith(prefix):
                raise SystemExit("Desktop package wallet address receipt failed verification")


def verify_update_bundle(path, version, expected):
    with path.open("rb") as source:
        if source.read(8) != b"MONUPD01":
            raise SystemExit("Update bundle magic verification failed")
        version_length = source.read(2)
        if len(version_length) != 2:
            raise SystemExit("Update bundle version is truncated")
        version_length = struct.unpack("<H", version_length)[0]
        if not 1 <= version_length <= 64 or source.read(version_length) != version.encode("ascii"):
            raise SystemExit("Update bundle version verification failed")
        count = source.read(2)
        if len(count) != 2 or struct.unpack("<H", count)[0] != len(expected):
            raise SystemExit("Update bundle file count verification failed")
        for expected_name, expected_data in expected:
            name_size, content_size = struct.unpack("<HQ", source.read(10))
            digest = source.read(32)
            name = source.read(name_size).decode("ascii")
            if name != expected_name or content_size != len(expected_data):
                raise SystemExit("Update bundle entry verification failed")
            actual = sha256()
            remaining = content_size
            offset = 0
            while remaining:
                chunk = source.read(min(64 * 1024, remaining))
                if not chunk:
                    raise SystemExit("Update bundle payload is truncated")
                actual.update(chunk)
                if chunk != expected_data[offset:offset + len(chunk)]:
                    raise SystemExit("Update bundle payload differs from the release executable")
                offset += len(chunk)
                remaining -= len(chunk)
            if actual.digest() != digest:
                raise SystemExit("Update bundle payload hash verification failed")
        if source.read(1):
            raise SystemExit("Update bundle has trailing data")


def main():
    root = Path(__file__).resolve().parents[1]
    host = subprocess.check_output(["rustc", "-vV"], text=True).split("host: ")[1].splitlines()[0]
    platform = {
        "x86_64-pc-windows-msvc": "windows-x86_64",
        "x86_64-unknown-linux-gnu": "linux-x86_64",
        "x86_64-apple-darwin": "macos-x86_64",
        "aarch64-apple-darwin": "macos-arm64",
    }.get(host)
    if not platform or os.environ.get("CARGO_BUILD_TARGET"):
        raise SystemExit("Desktop packaging requires a supported native target")
    target = Path(os.environ.get("CARGO_TARGET_DIR", root / "target"))
    target = (root / target).resolve()
    subprocess.run([sys.executable, "tools/build_private.py", "--desktop"], cwd=root, check=True)

    mac = platform.startswith("macos")
    windows = platform.startswith("windows")
    suffix = ".exe" if windows else ""
    bin_dir = "Monario Wallet.app/Contents/MacOS/" if mac else ""
    files = {}
    for name in ("monario-wallet-gui", "monario-wallet", "monario-node", "monario-launch"):
        executable = name + suffix
        path = target / "release" / executable
        if platform.startswith("linux"):
            info = subprocess.check_output(["readelf", "--version-info", "--wide", str(path)], text=True)
            versions = [(int(major), int(minor)) for major, minor in re.findall(r"\bGLIBC_(\d+)\.(\d+)\b", info)]
            if not versions or max(versions) > (2, 39):
                raise SystemExit(f"{executable} requires an unsupported glibc ABI; build on Ubuntu 24.04")
        files[bin_dir + executable] = (path.read_bytes(), 0o755)
    if mac:
        info = dict(CFBundleExecutable="monario-wallet-gui", CFBundleName="Monario Wallet",
                    CFBundleIdentifier="org.monario.wallet", CFBundlePackageType="APPL",
                    CFBundleVersion="1", CFBundleShortVersionString="0.1.0",
                    NSHighResolutionCapable=True)
        files["Monario Wallet.app/Contents/Info.plist"] = (plistlib.dumps(info), 0o644)
    for name in ("README.md", "node.json", "root.json", "root-commitment.txt", "peers.json"):
        files[f"testnet/{name}"] = ((root / "launch/testnet" / name).read_bytes(), 0o644)
    descriptor = (root / "launch/bootstrap/testnet.json").read_bytes()
    if json.loads(descriptor)["fallback"] != json.loads(files["testnet/peers.json"][0]):
        raise SystemExit("Published peer envelope differs from the bundled testnet fallback")
    files["testnet/bootstrap.json"] = (descriptor, 0o644)
    files["README.md"] = ((root / "docs/desktop-release.md").read_bytes(), 0o644)
    checksums = "".join(f"{sha256(data).hexdigest()}  {name}\n" for name, (data, _) in sorted(files.items()))
    files["SHA256SUMS"] = (checksums.encode("ascii"), 0o644)

    filename = f"monario-testnet-desktop-{platform}"
    archive = target / (filename + (".zip" if windows or mac else ".tar.gz"))
    pending = archive.with_suffix(archive.suffix + ".new")
    paths = sorted(files)
    if windows or mac:
        with zipfile.ZipFile(pending, "w", compression=zipfile.ZIP_DEFLATED) as output:
            for path in paths:
                data, mode = files[path]
                entry = zipfile.ZipInfo(path)
                entry.create_system = 3
                entry.external_attr = (0o100000 | mode) << 16
                output.writestr(entry, data, compress_type=zipfile.ZIP_DEFLATED)
        with zipfile.ZipFile(pending) as output:
            if output.namelist() != paths or any(output.read(path) != files[path][0] for path in paths):
                raise SystemExit("Desktop archive verification failed")
            verify_package(output.read, bin_dir, platform)
    else:
        with pending.open("wb") as raw, gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as compressed:
            with tarfile.open(fileobj=compressed, mode="w", format=tarfile.USTAR_FORMAT) as output:
                for path in paths:
                    data, mode = files[path]
                    entry = tarfile.TarInfo(path)
                    entry.size, entry.mode = len(data), mode
                    output.addfile(entry, BytesIO(data))
        with tarfile.open(pending) as output:
            if output.getnames() != paths or any(output.extractfile(path).read() != files[path][0] for path in paths):
                raise SystemExit("Desktop archive verification failed")
            verify_package(lambda path: output.extractfile(path).read(), bin_dir, platform)
    pending.replace(archive)
    print(f"{sha256(archive.read_bytes()).hexdigest()}  {archive.name}")

    update_name = f"monario-testnet-update-{platform}.monupd"
    update_archive = target / update_name
    update_pending = update_archive.with_suffix(".monupd.new")
    gui_manifest = (root / "crates/wallet-gui/Cargo.toml").read_text(encoding="utf-8")
    version_match = re.search(r'(?m)^version\s*=\s*"([^"]+)"\s*$', gui_manifest)
    if not version_match:
        raise SystemExit("Could not determine the wallet package version")
    version = version_match.group(1)
    version_bytes = version.encode("ascii")
    if not 1 <= len(version_bytes) <= 64:
        raise SystemExit("Wallet package version is outside the update bundle limit")
    tools = sorted(
        (name.removeprefix(bin_dir), data)
        for name, (data, _) in files.items()
        if name.startswith(bin_dir)
        and name.removeprefix(bin_dir).startswith("monario-")
        and name.removeprefix(bin_dir).split(".", 1)[0]
        in {"monario-wallet-gui", "monario-wallet", "monario-node", "monario-launch"}
    )
    if len(tools) != 4 or len({name for name, _ in tools}) != 4:
        raise SystemExit("Update bundle must contain the four Monario executables")
    with update_pending.open("xb") as output:
        output.write(b"MONUPD01")
        output.write(struct.pack("<H", len(version_bytes)))
        output.write(version_bytes)
        output.write(struct.pack("<H", len(tools)))
        for name, data in tools:
            encoded = name.encode("ascii")
            output.write(struct.pack("<HQ", len(encoded), len(data)))
            output.write(sha256(data).digest())
            output.write(encoded)
            output.write(data)
        output.flush()
        os.fsync(output.fileno())
    if update_pending.stat().st_size > 512 * 1024 * 1024:
        update_pending.unlink()
        raise SystemExit("Update bundle exceeds wallet size limit")
    verify_update_bundle(update_pending, version, tools)
    update_pending.replace(update_archive)
    print(f"{sha256(update_archive.read_bytes()).hexdigest()}  {update_archive.name}")


if __name__ == "__main__":
    main()
