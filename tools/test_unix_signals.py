"""Run scanned release tests in a Linux filesystem/PID/network sandbox.

Provision Rust 1.96.0 and a dedicated populated Cargo cache before invoking this
runner. The sandbox has no network or access to the caller's other home files.
"""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--toolchain", type=Path, required=True)
parser.add_argument("--cargo-home", type=Path, required=True)
parser.add_argument("--full", action="store_true", help="run the entire private release suite")
args = parser.parse_args()
if sys.platform != "linux":
    raise SystemExit("This runner requires Linux")
if os.geteuid() == 0:
    raise SystemExit("Run the rootless sandbox as an unprivileged Linux user")
root = Path(__file__).resolve().parents[1]
toolchain = args.toolchain.resolve(strict=True)
cache = args.cargo_home.resolve(strict=True)
if (not cache.is_dir() or not toolchain.is_dir()
        or cache == Path.home() / ".cargo" or cache == Path.home()
        or cache in (root, toolchain) or cache in root.parents or cache in toolchain.parents):
    raise SystemExit("Supply a dedicated Cargo cache, not the live user cache or source/toolchain")
rustc = toolchain / "bin" / "rustc"
version = subprocess.run([str(rustc), "--version"], check=True, capture_output=True, text=True).stdout
if not version.startswith("rustc 1.96.0 "):
    raise SystemExit("The pinned Rust 1.96.0 toolchain is required")
sandbox = shutil.which("bwrap")
if not sandbox:
    raise SystemExit("bubblewrap is required; no non-isolated fallback is allowed")

child = r'''
import os, runpy, subprocess, sys
from pathlib import Path
parent_net = sys.argv[1]
assert os.readlink('/proc/self/ns/net') != parent_net, 'network namespace was not isolated'
interfaces = [line.split(':')[0].strip() for line in Path('/proc/net/dev').read_text().splitlines()[2:]]
assert interfaces == ['lo'], 'unexpected network interface'
assert len(Path('/proc/net/route').read_text().splitlines()) == 1, 'unexpected network route'
print('Verified isolated PID/network/filesystem sandbox; offline release validation', flush=True)
full = sys.argv[2] == 'full'
sys.argv = ['tools/build_private.py'] + (['--test'] if full else [])
built = runpy.run_path('tools/build_private.py')
if not full:
    targets = [(p, wd) for p, wd in built['test_executables'].items() if p.name.startswith('monario_node-')]
    assert len(targets) == 2, 'expected library and CLI binary test harnesses'
    for executable, directory in targets:
        subprocess.run([str(executable), 'cli::tests::signals::'], cwd=directory, env=built['env'], check=True)
'''
command = [sandbox, "--unshare-all", "--die-with-parent", "--new-session"]
for directory in ("/usr", "/bin", "/lib", "/lib64", "/etc/alternatives"):
    if Path(directory).exists():
        command += ["--ro-bind", directory, directory]
for file in ("/etc/ld.so.cache", "/etc/ld.so.conf"):
    if Path(file).is_file():
        command += ["--ro-bind", file, file]
command += [
    "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--tmpfs", "/run",
    "--bind", str(root), str(root),
    "--bind", str(cache), str(cache),
    "--ro-bind", str(toolchain), str(toolchain),
    "--setenv", "PATH", f"{toolchain / 'bin'}:/usr/bin:/bin",
    "--setenv", "CARGO_HOME", str(cache),
    "--setenv", "CARGO_NET_OFFLINE", "true",
    "--chdir", str(root),
    sys.executable, "-c", child, os.readlink("/proc/self/ns/net"),
    "full" if args.full else "signals",
]
subprocess.run(command, check=True)
