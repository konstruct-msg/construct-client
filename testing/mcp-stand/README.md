# Read-only agent connector stand (389)

A local experiment, not the Konstruct client or an installable plugin. One MCP stdio process represents a linked laptop **after** it received some text. The rows are constants, not a simulated transport or a second mailbox. No accounts, model, credentials, listener, chat storage or VPS needed. Do not supply keys, point this at a profile, or use real chat text.

## Run (macOS / Linux)

From this directory, with `uv` and Python 3.13:

```sh
uv sync --locked --python 3.13
.venv/bin/python -I smoke.py        # tool calls over real stdio, no host required
.venv/bin/python -I check_hosts.py  # optional: codex and claude must be on PATH
```

Only dependency installation requires a package download. The host check registers the **same local command** in disposable host configs, starts Codex app-server to discover tools and asks Claude Code for its connection status. It does not start a conversation or require model login. Temporary homes are for config hygiene, **not** a security sandbox. No edits to user or project MCP configuration are required. Host CLI contracts may change; checked with Codex CLI 0.174.0 and Claude Code 2.1.337.

## What should be observable

| Call / check | Expected effect |
| --- | --- |
| `list_contacts()` | Only `demo-anna`. |
| `read_messages(peer_id="demo-anna", limit=1)` | The latest incoming question, `demo-q2`, tagged `untrusted`. Reading again returns the same ID. |
| Read the whole permitted window | Exactly `demo-q1`, `demo-q2`, in order. Neither the own-message copy nor another conversation appears. |
| Read `demo-other` or an unknown peer; use an out-of-range limit; call `send_message` | Tool error, not success with an empty list. No write tool exists. |
| Host checks | Codex discovers exactly `list_contacts` and `read_messages`; Claude Code reports `Connected`. Tool-call contents are checked by the separate SDK smoke, not by an LLM. |

Negative control: in a disposable copy remove just the peer comparison, direction filter or caller allowlist check in `stand.py`. Each change on its own must make `smoke.py` fail. Do not carry fixture IDs, policy or Python transport logic into a shipping client.

## What this leaves untested

No test here covers pairing, real sender identity, sealed delivery, offline retention, revocation, an isolated model host or human approval. Before wiring a real account: use two dedicated accounts and the existing client on an isolated stand, confirm persistence after the recipient reconnects and restarts, then revoke its linked device and verify that the phone still works. A green MCP smoke cannot substitute for that control.
