#!/usr/bin/env python3
"""Operator-paced, read-only MCP driver for one guarded 389 stand cycle."""
import argparse
import asyncio
from contextlib import asynccontextmanager
import json
import os
from pathlib import Path
import re
import sys
import uuid

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from prepare import StandError, digest

TOOLS = {"list_contacts", "read_messages"}


def account_id(value):
    parsed = uuid.UUID(value)
    if parsed.int == 0 or str(parsed) != value:
        raise ValueError("use a canonical, non-nil UUID")
    return value


def load_config(path, origin):
    settings = json.loads(path.read_text())
    if not isinstance(settings, dict) or set(settings) != {"server", "peer_id"} or settings["server"] != origin:
        raise StandError("profile config does not match the guarded origin")
    return account_id(settings["peer_id"])


def profile_dir(name):
    if not re.fullmatch(r"389-[a-z0-9-]{1,44}", name):
        raise StandError("use a dedicated profile named 389-…")
    base = (
        Path.home() / "Library/Application Support"
        if sys.platform == "darwin"
        else Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local/share")
    )
    return base / f"construct-linked-{name}"


def binding(manifest, authorized_origin):
    entry = json.loads(manifest.read_text())
    if entry["origin"] != authorized_origin:
        raise StandError("manifest is for a different origin")
    binary = entry["binaries"]["mcp"]
    root = manifest.parent.resolve()
    exe = (root / binary["path"]).resolve()
    if not exe.is_relative_to(root) or digest(exe) != binary["sha256"]:
        raise StandError("connector does not match the guarded build")
    return exe


def messages(result, expected_peer, excluded_texts=()):
    if result.isError:
        raise StandError("read refused")
    body = payload(result)
    if set(body) != {"messages"} or not isinstance(body["messages"], list) or len(body["messages"]) > 10:
        raise StandError("unexpected transcript envelope")
    seen = set()
    for row in body["messages"]:
        if (
            not isinstance(row, dict)
            or set(row) != {"message_id", "peer_id", "text", "trust"}
            or row["peer_id"] != expected_peer
            or row["trust"] != "untrusted"
            or not isinstance(row["message_id"], str)
            or not isinstance(row["text"], str)
            or row["message_id"] in seen
            or row["text"] in excluded_texts
        ):
            raise StandError("unexpected row or disclosure")
        seen.add(row["message_id"])
    return body["messages"]


def payload(result):
    if len(result.content) != 1 or result.content[0].type != "text":
        raise StandError("unexpected tool response format")
    data = json.loads(result.content[0].text)
    if not isinstance(data, dict):
        raise StandError("expected an object from tool")
    return data


def matches_message(rows, message_id, text):
    matches = [r for r in rows if r["message_id"] == message_id or r["text"] == text]
    if not matches:
        return False
    if len(matches) != 1 or matches[0]["message_id"] != message_id or matches[0]["text"] != text:
        raise StandError("delivered text or ID does not match the sender")
    return True


def refused(result, forbidden):
    if (
        not result.isError
        or result.structuredContent is not None
        or any(content.type != "text" for content in result.content)
        or any(value in content.text for content in result.content for value in forbidden)
    ):
        raise StandError("expected a refusal with no private data")


async def until(find, failure, seconds=60):
    # Wait for the effect, not merely a stream status or subprocess exit.
    loop = asyncio.get_running_loop()
    deadline = loop.time() + seconds
    while loop.time() < deadline:
        async with asyncio.timeout(deadline - loop.time()):
            if await find():
                return
        await asyncio.sleep(min(2, max(0, deadline - loop.time())))
    raise StandError(failure)


def parameters(exe, name):
    keyring_environment = {
        key: os.environ[key] for key in
        ("XDG_DATA_HOME", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS")
        if key in os.environ
    }
    return StdioServerParameters(command=str(exe), args=["serve", "--profile", name], env=keyring_environment)


@asynccontextmanager
async def connector(server):
    with open(os.devnull, "w") as discard:
        async with stdio_client(server, errlog=discard) as (rx, tx), ClientSession(rx, tx) as client:
            async with asyncio.timeout(15):
                await client.initialize()
                tools = (await client.list_tools()).tools
            if len(tools) != 2 or {t.name for t in tools} != TOOLS:
                raise StandError("unexpected tool inventory")
            yield client


async def prompt(line):
    return (await asyncio.to_thread(input, line)).strip()


async def read(client, peer):
    return await client.call_tool("read_messages", {"peer_id": peer, "limit": 10})


async def verify(exe, origin, name, third):
    directory = profile_dir(name)
    config_path = directory / "config.json"
    peer = load_config(config_path, origin)
    if peer == third:
        raise StandError("third peer must differ from the granted peer")
    if not (directory / "store.db").is_file():
        raise StandError("pair this disposable profile before running the driver")
    server = parameters(exe, name)

    tag = uuid.uuid4().hex[:12]
    primer, text, other, own, after = (
        f"389-{tag}-{kind}" for kind in ("primer", "ask", "other", "own", "after")
    )
    print("Preflight: opening the already-paired profile.")
    async with connector(server) as client:
        print(f"Connector is running. Send Anna → Boris this synthetic primer now: {primer}")
        primer_id = account_id(await prompt("Anna's QUEUED primer UUID: "))

        async def ready():
            result = await read(client, peer)
            if result.isError or not matches_message(messages(result, peer), primer_id, primer):
                return False
            contacts = await client.call_tool("list_contacts", {})
            if contacts.isError:
                return False
            if payload(contacts) != {"peer_ids": [peer]}:
                raise StandError("preflight returned a different grant")
            return True

        await until(ready, "exact online primer not readable through the paired profile")
        print("Preflight: exact primer read confirmed.")
    # Leaving stdio_client shuts down its child. Only now send the measured offline message.
    print(f"Connector stopped. Send these synthetic texts with the ordinary clients:\n"
          f"  Anna → Boris: {text}\n  Third → Boris: {other}\n  Boris → Anna: {own}")
    print("Confirm Boris got the first two, Anna got the own-copy control, and the connector stayed stopped.")
    message_id = account_id(await prompt("Anna's QUEUED message UUID: "))
    if await prompt("Type confirmed when the three primary-client controls passed: ") != "confirmed":
        raise StandError("primary-client controls not confirmed")

    for phase in ("reconnect", "restart"):
        async with connector(server) as client:
            async def seen():
                result = await read(client, peer)
                return not result.isError and matches_message(messages(result, peer, (other, own)), message_id, text)

            await until(seen, f"exact text and sender ID not confirmed on {phase}")
            refused(await read(client, third), (text, other, own, message_id))
            print(f"{phase}: exact ID/text and refusal of third-peer request confirmed")

            if phase == "restart":
                print(f"Revoke only the linked profile on Boris's primary, then send Anna → Boris: {after}")
                if await prompt("Type confirmed when the link disappeared and Boris got this new text: ") != "confirmed":
                    raise StandError("revocation and post-revocation primary control not confirmed")

                async def revoked():
                    result = await read(client, peer)
                    if not result.isError:
                        raise StandError("live connector still disclosed after confirmed revocation")
                    refused(result, (text, other, own, after, message_id))
                    return not (directory / "store.db").exists()

                await until(revoked, "live read refused, but ordinary client did not wipe its revoked store")
                print("revocation: live read refused and the dedicated store was removed")

    # An expected start refusal is distinguishable from a successful start still in
    # its normal pre-authentication wait: the old encrypted store is now absent.
    if load_config(config_path, origin) != peer or (directory / "store.db").exists():
        raise StandError("revoked profile was replaced or configuration changed")
    process = await asyncio.create_subprocess_exec(
        exe, "serve", "--profile", name,
        stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
    )
    try:
        async with asyncio.timeout(15):
            stdout, stderr = await process.communicate()
        if process.returncode == 0 or stdout or b"could not restore the linked profile" not in stderr:
            raise StandError("revoked profile did not refuse restart as expected")
    finally:
        if process.returncode is None:
            process.kill()
            await process.wait()
    print("PASS: exact delivered text survived restart; revoked profile refused both live reads and restart.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--authorized-origin", required=True)
    parser.add_argument("--profile", required=True)
    parser.add_argument("--third-peer", required=True)
    args = parser.parse_args()
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        parser.exit(1, "operator terminal required; do not capture the session\n")
    try:
        exe = binding(args.manifest, args.authorized_origin)
        asyncio.run(verify(exe, args.authorized_origin, args.profile, account_id(args.third_peer)))
    except StandError as error:
        parser.exit(1, f"NOT VERIFIED: {error}\n")
    except (Exception, KeyboardInterrupt):
        # SDK errors and subprocess diagnostics can contain request/response data.
        parser.exit(1, "NOT VERIFIED: invalid setup, cancellation or transport failure; no transcript printed\n")
    finally:
        print("Cleanup: delete test accounts with their primaries before removing profiles; no files deleted by this driver.")


if __name__ == "__main__":
    main()
