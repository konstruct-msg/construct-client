# Operator setup for pilot 389

This is an experimental pilot for **dedicated test accounts only**. A single
[authorized stand run](../../testing/mcp-linked/README.md) verified native macOS keychain
pairing, exact linked delivery through MCP and revocation without a model. A separate
synthetic host run passed in Codex CLI and Claude Code. Linux keyring remains unverified.
Do not connect real chats: MCP output enters the assistant host and may be sent to its
model provider or retained by the host. Revoking the device does not recall that copy.

Pair in an operator terminal (not a recorded session); never register `pair` as an MCP command.
Use a separate local OS user if needed.

1. Build with `cargo build -p construct-mcp`. Use a client build that already trusts the test deployment; never add a test pin to a release or take a pin from the relay at runtime.
2. Pick a fresh name (1–48 lowercase ASCII letters, digits or hyphens). Run `construct-mcp pair --profile pilot` once. Without configuration it prints the expected file path and stops **before** network or key-store access. The directory is `<local data dir>/construct-linked-pilot`, not the desktop/TUI profile. On Linux this is beneath `$XDG_DATA_HOME` (normally `~/.local/share`).
3. In that directory create `config.json` yourself. Supply the HTTPS origin of the authorized stand and the **account UUID** of the single permitted correspondent, checked using the ordinary client. Not a username or device ID. Example placeholders:
   ```json
   {"server":"https://stand.invalid:443","peer_id":"00000000-0000-4000-8000-000000000001"}
   ```
4. Repeat `construct-mcp pair --profile pilot`. It must be able to create a SQLCipher store with a key kept **and read back** by the OS key store before displaying a join code. Approve that code on the primary test device. Do not paste it into a model or log. Success means this client saved the approved session, key record and starting cursor (if present); it is not proof of message delivery.
5. The process exits. No listener, model, history import or message send starts. Re-running pair refuses a nonempty profile rather than replacing it. On failure after approval, revoke the device on the primary before trying again. A killed process may leave a partial profile; do not treat it as a valid link or share its files. Use a fresh name for a new attempt.

There is no password/key option via arguments, environment or stdin and no key-file fallback. The OS keyring and directory lock are per profile; they are not a sandbox against another program running as the same user. Do not change the endpoint of a paired profile to point at another deployment.

## Reading on the stand

`construct-mcp serve --profile pilot` restores the same profile with the normal device
sign-in and message stream. It does not import history or expose a send tool. The device is
still an ordinary linked device on the network; only the **MCP output** is narrowed.

- `list_contacts()` returns the single granted contact ID, not an address book.
- `read_messages(peer_id, limit)` accepts integer limits from 1 through 10 (default 10).
  It returns IDs and untrusted incoming plain text from at most the latest ten transcript rows.
  Own copies, other chats, attachments and blocked peers are not disclosed.
- Each tool call needs a confirmed stream and fresh, direct, authenticated block and device
  list reads. A connection error, auth transition or observed mailbox gap stops disclosure;
  neither an unavailable store nor an unavailable server yields empty history. A heartbeat
  confirms connectivity, not that every pending message has been received.
- To pause, **stop the local process**. Start it again only after checking the stand and
  profile. A change to `config.json` while the process runs is a refusal, not a way to hot
  switch chats. The profile also refuses to read with an open saved mailbox-gap notice.
- Revoke on the primary device; revocation cannot recall text already released to the host.
  Use only a disposable build restricted to the authorized test endpoint and trust key.
  Do not point the command at production, reuse a Desktop/TUI profile, or configure a live
  assistant host before the deterministic test driver has checked the stand.
