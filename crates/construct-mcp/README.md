# Operator setup for pilot 389

This binary **only pairs** a new, dedicated test device. It is not yet a server for Codex or Claude Code. Do not register the pairing command as an MCP tool. Use test accounts, a separate local OS user if needed, and an operator terminal (not a recorded session).

1. Build with `cargo build -p construct-mcp`. Use a client build that already trusts the test deployment; never add a test pin to a release or take a pin from the relay at runtime.
2. Pick a fresh name (1–48 lowercase ASCII letters, digits or hyphens). Run `construct-mcp pair --profile pilot` once. Without configuration it prints the expected file path and stops **before** network or key-store access. The directory is `<local data dir>/construct-linked-pilot`, not the desktop/TUI profile. On Linux this is beneath `$XDG_DATA_HOME` (normally `~/.local/share`).
3. In that directory create `config.json` yourself. Supply the HTTPS origin of the authorized stand and the **account UUID** of the single permitted correspondent, checked using the ordinary client. Not a username or device ID. Example placeholders:
   ```json
   {"server":"https://stand.invalid:443","peer_id":"00000000-0000-4000-8000-000000000001"}
   ```
4. Repeat `construct-mcp pair --profile pilot`. It must be able to create a SQLCipher store with a key kept **and read back** by the OS key store before displaying a join code. Approve that code on the primary test device. Do not paste it into a model or log. Success means this client saved the approved session, key record and starting cursor (if present); it is not proof of message delivery.
5. The process exits. No listener, model, history import or message send starts. Re-running pair refuses a nonempty profile rather than replacing it. On failure after approval, revoke the device on the primary before trying again. A killed process may leave a partial profile; do not treat it as a valid link or share its files. Use a fresh name for a new attempt.

There is no password/key option via arguments, environment or stdin and no key-file fallback. The OS keyring and directory lock are per profile; they are not a sandbox against another program running as the same user. Do not change the endpoint of a paired profile to point at another deployment.

The companion client API selects plain received text from at most the latest ten transcript rows, using the operator grant, current contact/block state and stored sender/recipient. It returns IDs and text only. It is **not** a public offline read command. Before exposing this to a host, a live adapter must enforce connection status, pause, revocation and the current grant at disclosure; changed policy or an unavailable store must never open the cache.
