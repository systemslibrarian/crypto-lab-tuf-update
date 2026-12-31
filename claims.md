# Claims and their evidence — Secure Software Updates (TUF)

Every claim the page makes, how it is produced, the test that pins it, the source, and how far it can be read.

| Claim | Execution mode | Evidence (test name) | Source | Interpretation limit |
|---|---|---|---|---|
| Canonical JSON, SHA-256 and ECDSA P-256 signatures agree with node:crypto; thresholds count distinct keys the role lists | computed (WebCrypto) | unit `canonical JSON…`, `SHA-256 matches node:crypto…`, `thresholds count distinct keys…` | TUF specification §4 (document formats) | Keys generated in the browser per page |
| The ordinary update installs 1.4.2; every hash in the chain and every signature re-verified outside the page | computed | unit `an ordinary update installs 1.4.2…`; claims `the ordinary update: every hash in the chain recomputed…` | TUF specification §5.3–5.7 | Logical clock in hours |
| A keyless mirror fools the signed-list client by freeze, rollback and mix-and-match, and never the TUF client; signatures stop the arbitrary package, expiry the freeze, consistency the mix, rollback and expiry together the rollback | computed | unit `signed is not enough…`, `each check group stops its own attacks…`; claims `a keyless mirror fools the signed list and never the TUF client…` | Cappos et al. 2008; TUF specification §1.5.2 | Five representative attacks |
| Stolen keys: malware needs the targets key with the online keys, or two root keys; freeze windows end at the first expiry the attacker cannot renew (20, 68, 2060, 20, 8060, 20 hours; unbounded with two root keys), confirmed by running the client an hour before and at each bound | computed | unit `key compromise…`; claims `key compromise: malware needs…` | Samuel et al. 2010; TUF specification §6.1 | This repository's lifetimes and schedule |
| Rotation: the backdoor installs before the new root; after root v2 the stolen key and a root signed by one root key are refused | computed | unit `rotation…`; claims `rotation: the stolen key installs once…` | TUF specification §5.3, §6.1 | Recovery, not prevention |
| The client never installs a file that is not the one the metadata names | computed | unit `a client never trusts a file that is not the one the metadata names` | TUF specification §5.7 | — |
| Challenge: the replay program wins 1, 1, 12/16, 0; no published combination beats full TUF at hour 612 or 700; the Python kit's decisions match the real client on 80 shared cases | computed | unit `replaying the client’s own metadata wins exactly as predicted…`, `no answer at all beats full TUF…`, fixtures; Python `test_shared_browser_python_fixtures`, `test_worked_program_wins_exactly_as_predicted`; claims `the worked Python program wins exactly as predicted…` | TUF specification §5.4 | A mirror without keys |
| Negative claim | computed | claims `the negative claim: every check passes at hour 605, and the client still runs 1.4.1` | TUF specification §5.4; Cappos et al. 2008 | See below |

## Negative claim

> A TUF client cannot know that a newer release exists until the timestamp it trusts expires. For up to the timestamp’s lifetime — 24 hours here — a mirror that keeps serving the metadata the client already has passes every check, and the client keeps running the release the fix replaces.

Fixture: exhibit 05 at hour 605. Root expiry ✓, timestamp signatures ✓, unchanged timestamp version ✓, trusted timestamp expiry (612) ✓; the client runs 1.4.1, five hours after 1.4.2 — **EVERY CHECK PASSED — AND THE CLIENT STILL RUNS 1.4.1**. At hour 611 the same; at hour 612 the replay is refused.

When the timestamp version is unchanged, this client checks the trusted timestamp's expiry before stopping, as the reference implementation (python-tuf) does when it next loads the snapshot.

## Mutations

`scripts/mutate.mjs`: 12 of 12 killed (`mutations/observed.json`). `mutations/check-student-challenge.mjs`: 11 of 11 killed (`docs/evidence/student-challenge-mutations.json`).
