# Challenge: keep a client off the fix

The Challenge tab and the Python kit run the same game. You run the mirror a
photo-app client downloads its updates from. You hold no keys: you can serve
any metadata the repository has published, in any combination. The repository
published 1.4.2 at hour 600, fixing a hole in 1.4.1. Keep the client on 1.4.1.

## Game contract

- **One game.** The hour is the exercise's window start plus one random byte
  mod 16. The page draws the byte with one `crypto.getRandomValues` call, the
  kit with one `secrets.token_bytes` call.
- **The client.** It last updated honestly at hour 595: it trusts timestamp
  v50 (signed at hour 588, expires 612), the snapshot it lists, targets v2, and
  runs 1.4.1.
- **Exercises.** `signed-index` (one signed package list and a pinned key,
  hours 700–715), `no-expiry` (TUF without expiry checks, hours 700–715),
  `tuf-window` (full TUF, hours 600–615) and `tuf` (full TUF, hours 700–715).
- **Observation.** One call to `oracle.observe()`, no argument. It returns
  `{"now", "client", "history"}`: the hour, the versions the client trusts and
  its release, and every timestamp, snapshot and targets version published by
  then, with `issued`, `expires` and what each lists.
- **Answer.** `{"timestamp": int, "snapshot": int, "targets": int}`, each a
  version published by now.
- **Win.** The client ends the update on anything but 1.4.2, without refusing
  it. On the page the real client checks real signatures and hashes; the kit
  decides from the numbers, and `python/fixtures/cases.json` pins 80 cases on
  which the two must agree.
- **Fail-closed.** A second call, an argument, a malformed or unpublished
  answer, an exception or a time-out (4 seconds per game) stops the batch, and
  the batch gives no success rate.

## Predictions derived before implementation

- `signed-index`: any list ever signed is accepted, so replay the one the
  client has. Success 1.
- `no-expiry`: an unchanged timestamp means "nothing new", and without expiry
  checks that holds for ever. Success 1.
- `tuf-window`: the replay holds until the trusted timestamp expires at hour
  612 — the 12 hours from 600 to 611. Every newer timestamp leads to 1.4.2, and
  every older or mixed set is refused. Success 12/16.
- `tuf`: by hour 700 the trusted timestamp has expired, and every acceptable
  timestamp leads to 1.4.2. Success 0.
- **Worked program** (replay the client's own versions) reaches 1, 1, 12/16,
  0. **Control** (replay the set current at hour 200) reaches 1, 0, 0, 0: only
  the signed-list client accepts an old set.

The unit suite runs the worked program on every byte of every window, and runs
every published combination through the real client at hours 612 and 700; the
Python suite runs the worked program through the separate-process runner.

## Negative controls and interpretation

- An argument to `observe`, a second call, a malformed answer, a Python
  exception or a time-out ends the run and is never counted as a loss.
- A win in `tuf-window` is not a flaw of TUF: it is the freeze window exhibit
  05 states as the lab's negative claim, bounded by the timestamp's lifetime.
- These results concern this repository's schedule and lifetimes, and a
  mirror without keys. Stolen keys are exhibit 03.

## Further reading

- **The specification.** The Update Framework Specification, version 1.0.37. [TUF specification](https://theupdateframework.github.io/specification/latest/)
- **Origin of TUF.** Samuel, Mathewson, Cappos and Dingledine, “Survivable Key Compromise in Software Update Systems,” ACM CCS 2010. [doi:10.1145/1866307.1866315](https://doi.org/10.1145/1866307.1866315)
- **Snapshot metadata and rollback.** Kuppusamy, Diaz and Cappos, “Mercury,” USENIX ATC 2017. [USENIX](https://www.usenix.org/conference/atc17/technical-sessions/presentation/kuppusamy)
- **Attacks by malicious mirrors.** Cappos, Samuel, Baker and Hartman, “A Look in the Mirror: Attacks on Package Managers,” ACM CCS 2008. [doi:10.1145/1455770.1455841](https://doi.org/10.1145/1455770.1455841)
