"""Check real CLI registrations without a model turn or changing the user's config."""

import asyncio
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path


NAME = "konstruct-fixture"
COMMAND = [sys.executable, "-I", str(Path(__file__).with_name("stand.py").resolve())]


async def codex_inventory(root, env):
    # Codex's own app-server protocol, no thread or model turn. The fixture
    # itself speaks standard MCP via the SDK.
    proc = await asyncio.create_subprocess_exec(
        "codex", "app-server", "--stdio", cwd=root, env=env,
        stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
    )

    async def request(number, method, params):
        proc.stdin.write((json.dumps({"id": number, "method": method, "params": params}) + "\n").encode())
        await proc.stdin.drain()
        while line := await proc.stdout.readline():
            response = json.loads(line)
            if response.get("id") == number:
                return response["result"]
        raise RuntimeError(f"Codex disconnected during {method}")

    try:
        async with asyncio.timeout(30):
            await request(1, "initialize", {"clientInfo": {"name": "fixture-check", "version": "0"}})
            result = await request(2, "mcpServerStatus/list", {"serverName": NAME})
            return next(row["tools"] for row in result["data"] if row["name"] == NAME)
    finally:
        proc.stdin.close()
        try:
            await asyncio.wait_for(proc.wait(), timeout=3)
        except TimeoutError:
            proc.kill()
            await proc.wait()


def main():
    with tempfile.TemporaryDirectory(prefix="konstruct-mcp-") as temp:
        root = Path(temp)
        env = {"PATH": os.environ["PATH"], "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1"}
        for var in ("HOME", "CODEX_HOME", "CLAUDE_CONFIG_DIR", "XDG_CONFIG_HOME"):
            (root / var).mkdir(mode=0o700)
            env[var] = str(root / var)

        def run(*cmd):
            return subprocess.check_output(cmd, cwd=root, env=env, text=True, timeout=30)

        run("codex", "mcp", "add", NAME, "--", *COMMAND)
        tools = asyncio.run(codex_inventory(root, env))
        if set(tools) != {"list_contacts", "read_messages"}:
            raise RuntimeError(f"Unexpected Codex tool inventory: {list(tools)}")
        print(f"{run('codex', '--version').strip()}: discovered {', '.join(sorted(tools))}")

        run("claude", "mcp", "add", "--scope", "local", "--transport", "stdio", NAME, "--", *COMMAND)
        status = run("claude", "mcp", "get", NAME)
        if not any(line.strip().startswith("Status:") and line.strip().endswith(" Connected")
                   for line in status.splitlines()):
            raise RuntimeError(f"Claude Code did not confirm a connection: {status}")
        print(f"{run('claude', '--version').strip()}: fixture connected")


if __name__ == "__main__":
    main()
