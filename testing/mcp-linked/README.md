# Pilot 389: live linked-device check

**Offline preparation only until the owner clears the authorized stand.** This is a
driver for the draft connector, not a rollout script. It does not create, pair,
send, revoke or delete anything. It uses no assistant or model. Keep the synthetic
SDK stand at `../mcp-stand` separate; this directory reuses only its locked Python dependencies.

## Prepare a disposable build

Run from the branch containing the connector fix, with compatible committed
`construct-core` and `construct-protos` siblings, the cache populated, and a working OS
keyring in the terminal session that will run MCP. Supply the owner's **test-only**
HTTPS origin including port and the independently verified Ed25519 **public** key in a
local file. Do not fetch a pin during the run, use a personal profile, or use production.

```sh
python3 testing/mcp-linked/prepare.py --origin "$AUTHORIZED_TEST_ORIGIN" \
  --public-key-file "$VERIFIED_TEST_PUBLIC_KEY"
```

The builder archives the committed client revision into a private, disposable directory.
Only that copy replaces the regular pin (it never adds to it) and builds debug binaries that
refuse other origins. It checks the test pin shape and a compiled origin refusal without
contacting the endpoint. The JSON manifest binds the executable hashes to this origin.
The manifest, binaries and homes are private stand artifacts; do not commit, distribute
or reuse them for release. Build natively on the eventual test machine, not on a different
OS/architecture. Tests of the script can use `.invalid` and the RFC fixture public key.

## Run, after clearance

1. Keep all terminals unrecorded; do not collect raw client output. Use the three prepared
   disposable probe homes and recognizable dedicated test accounts. To run a primary control,
   use the generated `probe` with `HOME` set to the relevant `homes/<role>`, `XDG_CONFIG_HOME`
   and `XDG_DATA_HOME` beneath it (`config` and `data`), `RUST_LOG=off`, and the explicit
   approved `--server`. Verify authentication of each primary and a baseline 1:1 send.
2. Follow [operator setup](../../crates/construct-mcp/README.md) with the built connector
   and a fresh name beginning with `389-`. Pair it to Boris **before** sending the test
   message. Keep QR and credentials in the operator terminal only. The disposable probe
   can approve on Boris's primary with `--approve-stdin`; never pass the link in argv,
   put it in a report or pipe it through the driver. Send one ordinary synthetic primer
   from the granted account so it is a contact in the linked profile.
3. Run the SDK driver. It first verifies the paired profile responds, then stops the
   connector before asking the operator to send the test messages and enter Anna's
   `QUEUED` UUID. It checks received ID **and** text, not the queue event alone.

   ```sh
   uv run --offline --frozen --project testing/mcp-stand \
     python testing/mcp-linked/drive.py --manifest "$STAND_MANIFEST" \
     --authorized-origin "$AUTHORIZED_TEST_ORIGIN" --profile "$DISPOSABLE_PROFILE" \
     --third-peer "$THIRD_TEST_ACCOUNT_UUID"
   ```

4. Follow the prompts: primary control receipts, exact linked read after reconnect,
   same result after process restart, and explicit refusal of the third peer. The driver
   checks that the returned window contains neither the third conversation's control
   text nor Boris's own-copy text. Presence of those excluded controls in the linked
   store is not asserted by this black-box driver; the local encrypted-store tests
   exercise the exclusion with rows actually present.
5. On Boris's primary, revoke **that one** linked device, confirm it disappears, and
   confirm the next synthetic text still gets to Boris. Driver success requires a
   refusal on the live connector, removal of its revoked store by the ordinary client,
   and refusal to restart the revoked profile. A timeout, missing `QUEUED` ID, or empty
   successful output is not proof of revocation or delivery.
6. Delete the test accounts with their primaries and verify deletion **before** removing
   local profiles. If anything fails, stop and preserve the private state for authorized
   cleanup. Do not retry by clearing homes or registering replacement accounts. Report
   only versions, counts and outcomes, not IDs, text, logs, QR or tokens.

## Local verification without an endpoint

```sh
uv run --offline --frozen --project testing/mcp-stand \
  python testing/mcp-linked/test_driver.py
```
