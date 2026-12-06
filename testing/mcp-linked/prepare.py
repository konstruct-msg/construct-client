#!/usr/bin/env python3
"""Build a disposable test-only connector and probe from committed source.

No network probes, account actions, or changes to a checkout. Cargo uses only cached deps.
The operator supplies the independently verified public key and authorized HTTPS origin.
"""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[2]
CLIENT = Path("crates/construct-client/src")
PROBE = Path("crates/construct-client/examples/probe.rs")
PIN = re.compile(r'^const PINNED_CERTIFICATE_KEYS: &\[&str\] = &\["([A-Za-z0-9+/=]+)"\];$', re.M)
DEFAULT_PROBE_ORIGIN = re.compile(r'^        server: "https://([^/:"]+):[0-9]+".into\(\),$', re.M)
ORIGIN = re.compile(r"https://([a-z0-9-]+(?:\.[a-z0-9-]+)+):([1-9][0-9]{0,4})")


class StandError(Exception):
    pass


def validate(origin, pin, normal_probe, normal_trust):
    normal = DEFAULT_PROBE_ORIGIN.findall(normal_probe)
    pins = PIN.findall(normal_trust)
    if len(normal) != 1 or len(pins) != 1:
        raise StandError("stand source anchors changed; review before rebuilding")
    match = ORIGIN.fullmatch(origin)
    if (
        not match
        or int(match[2]) > 65535
        or match[1] == normal[0]
        or not re.search("[a-z]", match[1].split(".")[-1])
    ):
        raise StandError("supply the authorized HTTPS origin with an explicit port, not the regular server")
    try:
        key = base64.b64decode(pin, validate=True)
    except ValueError:
        raise StandError("stand public key must be canonical base64") from None
    if len(key) != 32 or base64.b64encode(key).decode("ascii") != pin or pin == pins[0]:
        raise StandError("supply a distinct, verified 32-byte public test key")


def replace_once(path, anchor, update):
    source = path.read_text()
    if source.count(anchor) != 1:
        raise StandError("stand source anchor changed; review before rebuilding")
    path.write_text(source.replace(anchor, update, 1))


def patch_snapshot(tree, origin, pin):
    trust = tree / CLIENT / "trust.rs"
    validate(origin, pin, (tree / PROBE).read_text(), trust.read_text())
    old_pin = PIN.search(trust.read_text())
    assert old_pin is not None, "validation checks exactly one pin"
    replace_once(
        trust, old_pin[0],
        f'#[cfg(not(debug_assertions))]\ncompile_error!("disposable stand sources cannot produce a release");\n\n'
        f'const PINNED_CERTIFICATE_KEYS: &[&str] = &["{pin}"];',
    )

    # Both authenticated and anonymous gRPC lanes are guarded. Leave TLS and the
    # actual app/engine alone. Fail before selecting an endpoint or sending anything.
    ctor = "    fn with_lane(server_url: &str, lane: Lane) -> Self {\n"
    replace_once(
        tree / CLIENT / "grpc/client.rs", ctor,
        ctor + f'        assert!(server_url == "{origin}", "stand build refuses this origin");\n',
    )
    # Refuse the wrong profile config before requesting a keyring entry or making a QR.
    normalized = '        settings.server = format!("https://{authority}");\n'
    replace_once(
        tree / CLIENT / "client/linked_profile.rs", normalized,
        normalized + f'        ensure!(settings.server == "{origin}", "stand build refuses this origin");\n',
    )
    # Approval is operator-only. Do not put join codes in argv or process environment.
    replace_once(tree / PROBE, "    approve: Option<String>,\n",
                 "    approve: Option<String>,\n    approve_stdin: bool,\n")
    replace_once(tree / PROBE, "        approve: None,\n",
                 "        approve: None,\n        approve_stdin: false,\n")
    replace_once(tree / PROBE, '            "--approve" => args.approve = Some(value()),\n',
                 '            "--approve-stdin" => args.approve_stdin = true,\n')
    # Emit the existing probe logs only in an explicitly disposable HOME. The
    # marker directory is not a security sandbox; it prevents accidental reuse
    # of the ordinary operator profile (including its legacy session).
    probe = "    let mut args = parse_args();\n"
    replace_once(
        tree / PROBE, probe,
        probe + f'    assert!(args.server == "{origin}", "stand build refuses this origin");\n' +
        """    let home = std::path::PathBuf::from(std::env::var_os("HOME").expect("isolated HOME"));
    assert!(
        home.is_absolute() && home.join(".konstruct-389-probe").is_file()
            && std::env::var_os("XDG_CONFIG_HOME").as_ref().is_some_and(|p| p == home.join("config").as_os_str())
            && std::env::var_os("XDG_DATA_HOME").as_ref().is_some_and(|p| p == home.join("data").as_os_str()),
        "stand probe requires its prepared disposable HOME and XDG directories"
    );
    if args.approve_stdin {
        use std::io::IsTerminal as _;
        assert!(std::io::stdin().is_terminal() && std::io::stderr().is_terminal(),
            "approval requires an operator terminal");
        eprintln!("Paste the link request here (operator terminal only):");
        let mut code = String::new();
        std::io::stdin().read_line(&mut code).expect("read link request");
        args.approve = Some(code.trim().to_owned());
    }
""",
    )


def git(*args, repo=ROOT):
    return subprocess.check_output(["git", "-C", str(repo), *args])


def committed_revision(repo):
    if git("status", "--porcelain", "--untracked-files=no", repo=repo):
        raise StandError("commit source changes before building a disposable snapshot")
    return git("rev-parse", "HEAD", repo=repo).decode("ascii").strip()


def digest(path):
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def prepare(origin, pin, scratch_parent):
    revision = committed_revision(ROOT)
    dependencies = {
        name: (ROOT.parent / name).resolve(strict=True)
        for name in ("construct-core", "construct-protos")
    }
    dependency_revisions = {name: committed_revision(path) for name, path in dependencies.items()}
    validate(origin, pin, (ROOT / PROBE).read_text(), (ROOT / CLIENT / "trust.rs").read_text())
    private = Path(tempfile.mkdtemp(prefix="389-stand-", dir=scratch_parent)).resolve()
    tree = private / "construct-client"
    tree.mkdir()
    with tempfile.TemporaryFile() as archive:
        subprocess.run(["git", "-C", str(ROOT), "archive", revision], stdout=archive, check=True)
        archive.seek(0)
        with tarfile.open(fileobj=archive) as source:
            source.extractall(tree, filter="data")
    patch_snapshot(tree, origin, pin)
    for name, path in dependencies.items():
        (private / name).symlink_to(path, target_is_directory=True)
    target = private / "target"
    env = dict(os.environ, CARGO_TARGET_DIR=str(target), CONSTRUCT_PROTOS_DIR=str(private / "construct-protos"))
    for args in [
        ["test", "-p", "construct-client", "--lib", "every_pinned_key_is_a_32_byte_ed25519_key"],
        ["build", "-p", "construct-client", "--example", "probe"],
        ["build", "-p", "construct-mcp"],
    ]:
        subprocess.run(["cargo", args[0], "--offline", "--locked", *args[1:]], cwd=tree, env=env, check=True)
    if {name: committed_revision(path) for name, path in dependencies.items()} != dependency_revisions:
        raise StandError("dependency revision changed during the stand build")
    suffix = ".exe" if os.name == "nt" else ""
    files = {"mcp": target / "debug" / ("construct-mcp" + suffix),
             "probe": target / "debug/examples" / ("probe" + suffix)}
    # Exercise the compiled probe's first guard without valid endpoint, HOME or credentials.
    wrong_origin = "https://refused.invalid:443"
    if origin == wrong_origin:
        wrong_origin = "https://other.invalid:443"
    refused = subprocess.run(
        [files["probe"], "--server", wrong_origin],
        capture_output=True, timeout=5, check=False,
    )
    if refused.returncode == 0 or b"stand build refuses this origin" not in refused.stderr:
        raise StandError("compiled probe did not refuse a different origin")
    for role in ("anna", "boris", "third"):
        home = private / "homes" / role
        (home / "config").mkdir(parents=True)
        (home / "data").mkdir()
        (home / ".konstruct-389-probe").touch()
    manifest = private / "stand.json"
    manifest.write_text(json.dumps({
        "revision": revision, "dependencies": dependency_revisions, "origin": origin,
        "binaries": {
            name: {"path": str(path.relative_to(private)), "sha256": digest(path)}
            for name, path in files.items()
        },
    }) + "\n")
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--origin", required=True)
    parser.add_argument("--public-key-file", type=Path, required=True)
    parser.add_argument("--scratch-parent", type=Path, default=Path(tempfile.gettempdir()))
    args = parser.parse_args()
    os.umask(0o077)
    try:
        manifest = prepare(args.origin, args.public_key_file.read_text().strip(), args.scratch_parent)
    except StandError as error:
        parser.exit(1, f"stand not prepared: {error}\n")
    print(f"Disposable stand manifest: {manifest}")


if __name__ == "__main__":
    main()
