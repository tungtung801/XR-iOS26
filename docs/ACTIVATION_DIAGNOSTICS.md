# V85 activation diagnostics (P02)

## Purpose and boundaries

Phase 0 reproduced the V85 raw kernel offline and passed the P01 host regression suite. This does not establish a successful boot or a successful activation on a physical phone.

V85's documented same-device record handling does not prove server acceptance. The upstream validation notes explicitly call out an activation failure even after nanoregistryd started successfully and an unvalidated fresh activation flow. No current activation error domain/code, server response classification or matching physical-device log was supplied with the source snapshot. The cause is therefore unknown.

P02 is an offline observation utility. It does not change activation state, contact Apple, connect to a device, read private activation records, or modify the existing record-handling code. It cannot activate a phone, remove Activation Lock, or determine from a successful HTTP response that a device is activated.

## Evidence needed

Ask the owner of the original V85 experiment for:

- Exact on-screen activation error text, with account and device information removed.
- Whether the failure was on the current V85 source-derived build or a historical experiment.
- Whether the same XR activated normally on native iOS 18.7.12 before the experiment, and whether Wi-Fi or cellular was used.
- A short authorized, redacted activation-related unified-log text excerpt around the failed attempt, with the relevant process name retained (mobileactivationd, lockdownd, Setup, SetupAssistant or PurpleBuddy).
- The corresponding service error domain/code and any explicit response status, if available. Do not supply activation payloads, response bodies, account identifiers, device identifiers, SIM identifiers, key material, cookies or tokens.

The test device owner should use normal account/device activation procedures. If Apple's device activation service was unavailable at the time, or the SIM was unsupported, that is a separate documented failure category, not evidence of a porting bug.

## Local use

The source is `src/xr26_inspector/activation_diagnostics.py`. It accepts an existing UTF-8 text excerpt, not a binary logarchive, and does not retrieve logs itself. macOS Console or the `log show` utility may be used to export a short authorized excerpt from an existing logarchive; preserve process names. Consult the local `man log` for filtering and time range options. Keep the source capture local and outside the public Git repository.

From the repo root:

```sh
PYTHONPATH=src python3 -m xr26_inspector.activation_diagnostics --help
PYTHONPATH=src python3 -m xr26_inspector.activation_diagnostics /path/to/redacted-activation.txt
```

The report contains process-word mention counts, known NSError domain/code occurrence counts, explicit status-code mentions and counts of skipped or unknown entries. It intentionally omits all original text and unknown domain strings. It always marks activation result as unknown. A word match is not necessarily a process header or a genuine activation event. A statusCode mention may not refer to HTTP. Counts are occurrences, not unique transactions.

The parser is intentionally conservative and may miss log formats, phrases, process names and domains outside its small fixed vocabulary. It supports recognizable `Error Domain=... Code=...` and explicit status-value patterns, not arbitrary JSON/XML records. The 32 MiB input limit keeps analysis bounded. This does not guarantee anonymity of a report in every context: review even aggregate results before sharing. Never upload unredacted original logs or private backups.

## Synthetic demonstration

```sh
printf '%s\n' 'mobileactivationd: Error Domain=NSURLErrorDomain Code=-1009' \
  'Setup: HTTP response status: 503' > /tmp/xr26-activation-demo.txt
PYTHONPATH=src python3 -m xr26_inspector.activation_diagnostics /tmp/xr26-activation-demo.txt
```

This is invented fixture data, not an observation from V85.

## Regression tests

```sh
PYTHONPATH=src python3 -m unittest discover -s tests -p test_activation_diagnostics.py -v
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

The first command runs seven synthetic tests covering recognized errors, unknown domains, unrelated input, malformed codes, ambiguous success, long lines and invalid file input. No native SDK, Apple account, physical device or firmware archive is needed.

## Investigation gates

1. Confirm the exact error and the baseline's legitimate activation status; check service availability and network conditions.
2. Separate service launch/IPC failures from network transport failures and explicit service/device rejection.
3. Compare with a known-good native system using only appropriate logs and documented status. A code without context is not a root-cause diagnosis.
4. Propose a narrow compatibility fix only when evidence identifies the failing subsystem. Treat normal Apple server validation and account ownership checks as independent requirements.

P02 is diagnostic instrumentation only, not an activation fix and not a new boot candidate.
