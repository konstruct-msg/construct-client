from contextlib import asynccontextmanager, redirect_stdout
import io
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, patch

import drive
from prepare import CLIENT, PROBE, ROOT, StandError, digest, patch_snapshot, validate

ORIGIN = "https://pilot.invalid:443"
PEER = "00000000-0000-4000-8000-000000000001"
THIRD = "00000000-0000-4000-8000-000000000002"
ID = "00000000-0000-4000-8000-000000000003"
TEXT = "synthetic note"
# RFC 8032 §7.1, test 1 public key. Never a real deployment pin.
PIN = "11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="


def tool(data, error=False):
    return SimpleNamespace(
        isError=error, structuredContent=None,
        content=[SimpleNamespace(type="text", text=json.dumps(data))],
    )


class Build(unittest.TestCase):
    def test_patch_uses_exactly_one_independently_supplied_pin_and_guard(self):
        names = [CLIENT / name for name in ("trust.rs", "grpc/client.rs", "client/linked_profile.rs")] + [PROBE]
        with tempfile.TemporaryDirectory() as tmp:
            tree = Path(tmp)
            for name in names:
                dest = tree / name
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_text((ROOT / name).read_text())
            patch_snapshot(tree, ORIGIN, PIN)
            trust = (tree / names[0]).read_text()
            self.assertIn(f'&["{PIN}"];', trust)
            self.assertIn(f'server_url == "{ORIGIN}"', (tree / names[1]).read_text())
            self.assertIn(f'settings.server == "{ORIGIN}"', (tree / names[2]).read_text())
            self.assertIn(f'args.server == "{ORIGIN}"', (tree / PROBE).read_text())
            with self.assertRaises(StandError):
                patch_snapshot(tree, ORIGIN, PIN)

    def test_production_default_host_and_normal_pin_refused(self):
        normal_probe = '        server: "https://normal.invalid:443".into(),'
        normal_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        normal_trust = f'const PINNED_CERTIFICATE_KEYS: &[&str] = &["{normal_key}"];'
        validate(ORIGIN, PIN, normal_probe, normal_trust)
        for bad in ("http://pilot.invalid:443", "https://normal.invalid:444", "https://pilot.invalid",
                    "https://pilot.invalid:443/", "https://127.0.0.1:443", "https://pilot.invalid:65536"):
            with self.subTest(bad=bad), self.assertRaises(StandError):
                validate(bad, PIN, normal_probe, normal_trust)
        for bad in (normal_key, "not-base64", "YWJjZA=="):
            with self.subTest(bad=bad), self.assertRaises(StandError):
                validate(ORIGIN, bad, normal_probe, normal_trust)

    def test_manifest_binds_exact_binary_and_origin(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            exe = root / "construct-mcp"
            exe.write_bytes(b"fixture")
            manifest = root / "stand.json"
            manifest.write_text(json.dumps({
                "origin": ORIGIN, "binaries": {"mcp": {"path": exe.name, "sha256": digest(exe)}},
            }))
            self.assertEqual(drive.binding(manifest, ORIGIN), exe)
            with self.assertRaises(StandError):
                drive.binding(manifest, "https://other.invalid:443")
            exe.write_bytes(b"different build")
            with self.assertRaises(StandError):
                drive.binding(manifest, ORIGIN)


class Driver(unittest.TestCase):
    def setUp(self):
        self.row = dict(message_id=ID, peer_id=PEER, text=TEXT, trust="untrusted")

    def test_exact_message_and_empty_poll_are_different(self):
        rows = drive.messages(tool({"messages": [self.row]}), PEER)
        self.assertTrue(drive.matches_message(rows, ID, TEXT))
        self.assertFalse(drive.matches_message([], ID, TEXT))
        for field in ("message_id", "text"):
            changed = dict(self.row, **{field: "wrong"})
            with self.assertRaises(StandError):
                drive.matches_message([changed], ID, TEXT)
        with self.assertRaises(StandError):
            drive.messages(tool({"messages": [self.row, self.row]}), PEER)

    def test_rejects_leaks_and_does_not_count_an_empty_result_as_denied(self):
        for row in [dict(self.row, peer_id=THIRD), dict(self.row, text="own copy"),
                    dict(self.row, trust="trusted"), dict(self.row, extra="more than text")]:
            with self.assertRaises(StandError):
                drive.messages(tool({"messages": [row]}), PEER, ("own copy",))
        with self.assertRaises(StandError):
            drive.refused(tool({"messages": []}), (TEXT,))
        with self.assertRaises(StandError):
            drive.refused(tool({"diagnostic": TEXT}, error=True), (TEXT,))
        drive.refused(tool({"diagnostic": "unavailable"}, error=True), (TEXT,))

    def test_profile_requires_separate_name_and_exact_origin(self):
        with self.assertRaises(StandError):
            drive.profile_dir("../construct-tui")
        self.assertEqual(drive.profile_dir("389-a").name, "construct-linked-389-a")
        with tempfile.TemporaryDirectory() as tmp:
            config = Path(tmp) / "config.json"
            config.write_text(json.dumps({"server": ORIGIN, "peer_id": PEER}))
            self.assertEqual(drive.load_config(config, ORIGIN), PEER)
            with self.assertRaises(StandError):
                drive.load_config(config, "https://other.invalid:443")


class Cycle(unittest.IsolatedAsyncioTestCase):
    async def test_driver_stops_before_send_and_restarts_before_revoke(self):
        phases = []
        primer_id = "00000000-0000-4000-8000-000000000004"
        answers = iter([primer_id, ID, "confirmed", "confirmed"])
        nonce = "000000000000"

        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            (directory / "config.json").write_text(json.dumps({"server": ORIGIN, "peer_id": PEER}))
            store = directory / "store.db"
            store.touch()

            class Connector:
                async def call_tool(self, name, args):
                    if name == "list_contacts":
                        return tool({"peer_ids": [PEER]})
                    if args["peer_id"] == THIRD or "revoked" in phases:
                        return tool({"error": "unavailable"}, error=True)
                    if "sent" in phases:
                        message_id, kind = ID, "ask"
                    elif "primer" in phases:
                        message_id, kind = primer_id, "primer"
                    else:
                        raise AssertionError("read before the live primer")
                    return tool({"messages": [
                        dict(message_id=message_id, peer_id=PEER, text=f"389-{nonce}-{kind}", trust="untrusted")
                    ]})

            @asynccontextmanager
            async def open_connector(_params):
                phases.append("start")
                yield Connector()
                phases.append("stop")

            async def operator(question):
                if "primer" in question:
                    self.assertEqual(phases, ["start"])
                    phases.append("primer")
                elif "QUEUED" in question:
                    self.assertEqual(phases, ["start", "primer", "stop"])
                    phases.append("sent")
                if "disappeared" in question:
                    self.assertEqual(phases, ["start", "primer", "stop", "sent", "start", "stop", "start"])
                    phases.append("revoked")
                    store.unlink()
                return next(answers)

            process = SimpleNamespace(
                returncode=1,
                communicate=AsyncMock(return_value=(b"", b"could not restore the linked profile")),
            )
            with (
                patch.object(drive, "profile_dir", return_value=directory),
                patch.object(drive, "connector", open_connector),
                patch.object(drive, "prompt", operator),
                patch.object(drive.uuid, "uuid4", return_value=SimpleNamespace(hex=nonce)),
                patch.object(drive.asyncio, "create_subprocess_exec", AsyncMock(return_value=process)) as launch,
                redirect_stdout(io.StringIO()) as output,
            ):
                await drive.verify(directory / "fixture", ORIGIN, "389-fixture", THIRD)
            self.assertEqual(phases, ["start", "primer", "stop", "sent", "start", "stop", "start", "revoked", "stop"])
            self.assertIn("PASS: exact delivered text survived restart", output.getvalue())
            launch.assert_awaited_once()


if __name__ == "__main__":
    unittest.main()
