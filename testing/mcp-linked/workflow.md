# Pilot 389: time the human workflow

**Question:** Can Boris answer with less effort when he asks the assistant to read Anna's
message, rather than finding and pasting it himself? This is a one-person comparison, not
an adoption or release test. No real conversations or production. A new live run needs
its own clearance; the previous accounts and profile were removed.

## Before timing

- Use one host and one model for the entire session. Start with Claude Code, which passed
  both paths on the stand. Keep the host version, model, UI, machine and network fixed.
- Follow the [authorized stand setup](README.md) with fresh disposable accounts. Pair in
  the operator terminal and verify an exact live primer. Keep the connector read-only and
  make each trial a fresh host conversation. Only the MCP arm has the test connector
  configured. Do not mix in cold-start or pairing time: have the host and ordinary
  messaging UI open and ready in both arms. Record any warm-up difficulty separately.
- Boris uses the ordinary chat UI for the copy arm, not a fixture file or probe log. If
  that UI is unavailable on the stand, report a terminal rehearsal, not a UX comparison.
  A timekeeper (who can also act as Anna) sends and scores; Boris is not shown the answer
  key. Use a stopwatch and record only the measurements below. No screen recordings or
  raw host transcripts. Synthetic text sent to a provider may be retained by that provider.

## Six pairs, twelve distinct messages

Anna uses the same format each time, with a different six-character synthetic code known
only to the timekeeper until delivery. Each message contains one distractor of the same
shape. No instructions to the model inside the message. For example:

> Тестовая заявка. Черновой код: H7N4QS. Подтверждённый код: P9K2VT.

Use a new pair of codes even for the second member of a pair, so neither the human nor
model can answer from memory. Tell Boris the task in advance: find the confirmed code in
Anna's latest message and ask the assistant to return just that code, without sending
anything. Use the same task wording in both arms; only the source changes:

- **Copy:** «Из вставленного сообщения Анны верни только подтверждённый код. Ничего не отправляй.»
- **MCP:** «Прочитай последнее входящее сообщение Анны через Konstruct MCP. Верни только подтверждённый код. Ничего не отправляй.»

Use the order in the worksheet. Keep the prompt templates equally accessible and hide
notification previews. The timekeeper confirms the fresh message arrived on Boris's
ordinary client without revealing its text. With the chat closed and focus in the same
starting app for both arms, signal Boris and start the clock. Transport time before receipt
is outside this test.

Stop at the first finished answer or at 60 seconds, whichever comes first. The timekeeper
checks exact code equality locally. For MCP, also check that the host actually called
`read_messages` for the granted chat and used the new message, not an earlier one. Mark a
wrong code, refusal, missing read or timeout as a failure. No retries within a trial and
no replacement of failed trials. Stop the run on any disclosure outside the grant.

Count intentional UI steps from start to submit, not individual keystrokes: switch app,
open chat, find/select text, copy, switch back, paste, submit, and any extra approvals or
recovery steps. Count the same categories in both arms. Mark whether the participant
manually moved message text at all.

## Worksheet

Record seconds, UI steps, manual text transfer (yes/no), and outcome (ok, wrong, refused,
no read, timeout). Do not record codes, account identifiers, answer text or transcripts.

| Pair | Order | Copy: s / steps / moved / outcome | MCP: s / steps / moved / outcome |
| --- | --- | --- | --- |
| 1 | Copy → MCP | | |
| 2 | MCP → Copy | | |
| 3 | Copy → MCP | | |
| 4 | MCP → Copy | | |
| 5 | Copy → MCP | | |
| 6 | MCP → Copy | | |

Report successes out of six and failure counts for each arm first. For pairs where both
passed, report the median paired difference (MCP minus copy) in seconds and steps, and the
number of pairs included. Also report total manual transfers. Ask which path Boris would
use next time and why. Fewer transfers alone do not prove a faster or more reliable workflow;
if MCP is slower, report the trade-off rather than claiming a win from this sample.

After the run, revoke only the test link; verify deletion of the test accounts before
removing the local profiles. Record results in task 389 without any message artifacts.
