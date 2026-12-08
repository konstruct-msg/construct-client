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
   put it in a report or pipe it through the driver.
3. Run the SDK driver. It first opens the paired profile and asks for a synthetic online
   primer while the connector is running. It matches the primer's received text and ID,
   then stops the connector before asking for the measured offline send. For both, take
   Anna's `QUEUED` UUID from the operator terminal: success is the receiver's exact
   ID **and** text, not the queue event alone. Do not seed the primer before the
   connector's first start; that did not establish the contact in the live run.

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

## Observed on the stand

One cycle with client `9113b5a`, core `8bc2434`, protos `0f4ff0c` and native macOS
keychain passed using synthetic text and a deterministic stdio driver. The first
primer, sent before the connector's first start, reached the primary but was not
readable over MCP; a second primer sent with the connector open was read exactly.
After stopping the connector, the next message matched ID and text after reconnect
and after restart. The third-peer request was refused and neither excluded control
text was returned. After revocation, the primary still received a new message while
the linked profile refused a live read, wiped its store and refused restart. All
three newly created test accounts were deleted. No model or production run; Linux
keyring, limits and load are not covered by this result.

## Assistant-host comparison

A separate authorized cycle at client `b364d5c` used three fresh accounts and a
native macOS Keychain profile. Only after an online primer was read exactly did
we stop the connector and send the synthetic question. Each host used the same
two read-only tools. With no question pasted into the prompt, both called
`list_contacts` and `read_messages` and answered correctly.

| Host | MCP request | Same question pasted, no MCP |
| --- | ---: | ---: |
| Claude Code 2.1.337 | 10.8 s | 3.5 s |
| Codex CLI 0.174.0 | 14.0 s | 5.8 s |

One successful request per cell. These are CLI wall-clock times, including startup
and inference, not delivery latency. The paste arm was supplied with the synthetic
text as an input fixture; it does not time the human work of finding or copying it.
The useful observation is that the operator did not have to supply the message text,
not that the end-to-end workflow was faster. The primary's receipt was not confirmed
in this host comparison. The deterministic cycle above covers that separately.

Use a fresh scratch directory and only a per-run MCP config pointing at
`serve --profile` for the disposable profile; do not install it in a personal config.
For Claude Code, `--safe-mode` also disables the test MCP, so use restricted mode
with no user/project/local settings and an explicit `--strict-mcp-config`. For
Codex use `exec --ignore-user-config --ephemeral` and explicit per-run server
overrides; the successful run used the default model selection rather than the
user config. Neither CLI requires transferring login material to the connector.
Confirm the actual read/tool result, not just discovery, a correct answer or exit
code. Use only synthetic text and report outcomes, not host transcripts.

The linked device was revoked, its store and Keychain item were removed, and all
three test accounts were deleted. No real chats, send tools or production access.

For the next run, use the [six-pair human workflow worksheet](workflow.md). It starts
at primary receipt and times Boris's work, not just model invocation.

## Local verification without an endpoint

```sh
uv run --offline --frozen --project testing/mcp-stand \
  python testing/mcp-linked/test_driver.py
```
