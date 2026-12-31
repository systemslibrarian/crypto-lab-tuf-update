# NEW DEMO BRIEF — Secure Software Updates (TUF)

| Field | Value |
|---|---|
| Repo | `crypto-lab-tuf-update` |
| Title | Secure Software Updates |
| Subtitle | The Update Framework (TUF) · roles · thresholds · expiry · key rotation |
| Category | Protocols / applied signatures |
| Port | 4764 |
| Accent | dark `#b4f56e`, light `#4a7a14` |
| Primary sources | The TUF specification (version 1.0.37); Cappos et al., CCS 2008; Samuel et al., CCS 2010; Kuppusamy, Diaz and Cappos, USENIX ATC 2017 |

## 1. Scope

A repository with the four top-level TUF roles (root 2-of-3, targets, snapshot, timestamp), real ECDSA P-256 signatures over canonical JSON and SHA-256 hashes, on a logical clock in hours. Releases 1.4.0 at hour 0, 1.4.1 at 300 and 1.4.2 — the fix — at 600; the timestamp is re-signed every 12 hours and lives 24; the snapshot is re-signed when it is within two days of its one-week expiry. A client follows the specification's workflow (5.3 root, 5.4 timestamp, 5.5 snapshot, 5.6 targets, 5.7 fetch target), with four switchable groups of checks: signature thresholds, rollback, expiry and consistency. A second client checks one signed package list with a pinned key.

## 2. Security / correctness invariants

- Every signature is verified with WebCrypto ECDSA P-256 / SHA-256; key ids are SHA-256 of the canonical public key; a threshold counts distinct authorised keys.
- Root versions are accepted one at a time, each signed by a threshold of the trusted root's keys and of its own (6.1, 5.3).
- Each file becomes trusted as soon as it passes its checks (5.4–5.6); an unchanged timestamp is kept, its expiry checked, and the cycle continues with the trusted snapshot and targets it names; a failed download is retried on the next cycle.
- When root rotates the timestamp or snapshot keys, the trusted timestamp and snapshot are deleted (5.3.11, fast-forward recovery).
- Each file must be exactly the version and hash the file above lists; versions may not go backwards; every file must be unexpired.
- Outcomes are computed by running the client on the files the repository and attacker sign; nothing on the page is a hard-coded result.

## 3. Architecture

`src/tuf/` — canonical JSON, keys, metadata, repository, client, scenarios. `src/ui/` — one module per exhibit. `src/challenge/mirror-game.ts` — the Challenge, on the real client; `python/` — the same game decided from the numbers, pinned to the real client by shared fixtures.

## 4–7. UI, visual semantics, edge cases, extension seams

Standard Crypto Lab page order with the exhibit strip. Verdicts carry `data-verdict`; switched-off checks are shown as "Not checked", never as passes. Inputs out of range are refused, and a changed input retires an old result. Extension seams: delegations, consistent snapshots, TAP 4 multi-repository.

## Acceptance checks (written from the specification)

1. The honest update installs 1.4.2 with every check green.
2. Against a keyless mirror at hour 700: the signed-list client is fooled by freeze, rollback and mix-and-match; the TUF client refuses all four attacks. With one check group off: signatures → the arbitrary package; expiry → freeze; consistency → mix-and-match; rollback and expiry together → rollback.
3. Stolen keys: malware needs targets plus the online keys, or two root keys; online keys alone freeze for at most the first expiry among the files they cannot re-sign, confirmed by running the client an hour before and at that bound.
4. Rotation: the backdoor installs before the new root; after it, the stolen key and a one-key forged root are refused.
5. Negative claim: at hour 605 a replay passes every check and the client runs 1.4.1; at hour 612 it is refused.
6. Challenge: the replay program's exact success is 1, 1, 12/16 and 0; no published combination beats full TUF at 612 or 700.
