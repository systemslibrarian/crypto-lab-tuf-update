# Secure Software Updates

**The Update Framework (TUF) · roles · thresholds · expiry · key rotation**

Browser-based secure software updates — a signed package list and The Update Framework side by side against a malicious mirror, with real ECDSA P-256 roles, thresholds and expiry, stolen keys rotated through root, and a freeze window in which every check passes while the client runs the release the fix replaced.

## What It Is

An updater installs whatever it is told is the newest release, with the rights of the software it replaces. Signing the packages stops strangers from writing that software, but a signature says who made a file, not that it is current or that it belongs with the other files served beside it. A mirror with no keys at all can replay yesterday's signed list, roll a client back to a vulnerable release, or mix files from different days (Cappos et al., 2008).

The Update Framework answers with four roles, each with its own keys: **root** says which keys may sign for every role and how many must; **targets** lists each file's length and hash; **snapshot** pins the version of the targets file, so files from different days cannot be mixed; **timestamp** pins the current snapshot and is re-signed every few hours. Every signed file expires. The client checks the files top-down, in the order the specification's client workflow gives.

This lab runs a TUF repository and client in the page. Every signature is real ECDSA P-256 over canonical JSON, made with keys generated in the browser; every hash is SHA-256. What is simulated: the network, the mirror and the clock (hours on a logical clock). **Not production software — a teaching demo.**

## Exhibits

1. **Roles and an ordinary update** — the four roles, their keys, thresholds and lifetimes on a logarithmic timeline; an update from 1.4.1 to 1.4.2 with every check the client makes, in order; and an update that fails halfway, where what was verified stays trusted and a failed download is retried.
2. **Signed is not enough** — a malicious mirror replays, rolls back, mixes and signs with its own key, against a client that checks one signed list and against TUF; switch the TUF client's checks off to see what each stops.
3. **Key compromise** — choose any stolen keys and see which properties remain: no arbitrary software, no rollback, a bounded freeze. Seven key sets side by side; every freeze window is measured by running the client at the bound.
4. **Rotating keys** — the targets key is stolen and a backdoor installs; a new root, signed by two of three root keys, names a new targets key (the table shows the trust that changed), and the stolen key's signatures stop counting. A root signed by one stolen root key is refused. Then the fast-forward trap: an inflated timestamp version, and the §5.3.11 rule that lets the client recover when the key rotates.
5. **The freeze window** — the negative claim: replaying the client's own metadata passes every check until the trusted timestamp expires.
6. **Challenge** — `def forge(oracle) -> dict:` in Python: play the mirror and keep the client off the fix.

## When to Use It

- To see why signed packages are not enough, and what snapshot and timestamp metadata add.
- To see why some keys are kept offline, and what each stolen key buys an attacker.
- To see how a compromised key is replaced, and what a threshold of root keys protects.
- **Do NOT** read the freeze window as a flaw of this demo: it is a property of TUF, bounded by the timestamp lifetime a repository chooses.

## Live Demo

https://systemslibrarian.github.io/crypto-lab-tuf-update/

## What Can Go Wrong

A client that trusts one signed list accepts any list ever signed: replayed, rolled back or mixed. A TUF client with expiry switched off can be frozen for ever. One with consistency checks off accepts a targets file from another day. A stolen targets key together with the online keys installs a backdoor until the repository rotates it out. A repository whose root keys sit together loses everything with them.

## Real-World Usage

- Cappos, Samuel, Baker and Hartman found every one of ten package managers open to a malicious mirror, and obtained official mirror status at all five distributions they tried.
- TUF is the basis of PyPI's PEP 458 design, of Uptane for automotive updates, and of Sigstore's and Notary's root-of-trust distribution.

## How to Run Locally

```bash
npm ci
npm run dev          # http://localhost:5173/crypto-lab-tuf-update/
npm test             # unit tests (Vitest)
npm run test:e2e:all # accessibility gate + claims suite (Playwright, builds first)
npm run test:python  # native Python kit and shared fixtures
npm run test:mutations
npm run test:student-mutations
```

## Build & Verify

- **Unit tests (Vitest): 30 tests in 5 files** — canonical JSON, ECDSA signing and threshold counting; the repository's history; the client against every attack; each check group against the attacks it stops; the key-compromise matrix with freeze windows confirmed by running the client at each bound, and arbitrary key sets; rotation; fast-forward recovery; an update cut short (§5.4–5.6) and a retried download; the freeze window; the Challenge game, including every published combination at hours 612 and 700 run through the real client; shared fixtures.
- **Native Python kit: 15 tests** — the same game decided from the numbers, the 80 shared fixture cases the real client produced, the worked program and control, an oracle that offers `observe` and nothing else in a separate process, caught misuse, answers sent as on the page, async programs, the 4-second limit and the `run_game.py` command.
- **Claims suite (Playwright): 24 tests** — nine displayed-claim tests that re-derive the page's numbers independently (every served file re-hashed and every signature re-verified with node:crypto, the lifetime chart's scale, the interrupted update, the attack and compromise tables against the specification's rules, the interactive matrix against the table, rotation and its trust table, fast-forward recovery, and the negative-claim fixture at hours 605, 611 and 612), the reading section, and the Challenge's identity, exact runs, fail-closed paths, lifecycle, sharing and accessibility states.
- **Maintenance controls: 12 tests** on the workflow, pinning and provenance, run before every build.
- **Mutation ledgers: 27 of 27 killed** — 16 in `scripts/mutate.mjs` (foreign keys counted toward a threshold, an unchanged timestamp trusted for ever, no rollback checks, no targets consistency, thresholds of one, trusted targets that never expire, an unchecked download, an unsigned list installed, a wrong hash shown, no fast-forward recovery, a timestamp trusted only at the end, a download never retried, the key chain ignored, both §4.1d bites and an accessibility bite) and 11 in `mutations/check-student-challenge.mjs` (inverted scorer, the fix counted as a win, expiry ignored, future versions shown, an unpublished answer accepted, a second call, an argument, sticky failure, any answer accepted, the random source, the window). Evidence in `mutations/observed.json` and `docs/evidence/student-challenge-mutations.json`.
- **Accessibility gate: 4 full-drive tests** — axe-core WCAG 2.1 A/AA, arithmetic and non-text contrast, reflow at 380px, scroll-region and focus oracles over every driven state in dark and light.

## Claim-to-evidence table

The full table is in [claims.md](claims.md).

## Negative claim

> A client that receives only a replay of the metadata it already trusts cannot tell from that metadata whether a newer release exists. Expiry bounds how long the replay passes — 24 hours here, the timestamp’s lifetime — but does not guarantee that the client gets the latest release: until then every check passes, and the client keeps running the release the fix replaces.

Evidence fixture (exhibit 05, hour 605): every check of the cycle made and passed — root expiry, timestamp signatures, the unchanged timestamp, its expiry, and the trusted snapshot and targets it leads to — and the client runs 1.4.1 five hours after 1.4.2 was published — **EVERY CHECK PASSED — AND THE CLIENT STILL RUNS 1.4.1**. At hour 612 the same replay is refused; refusing it does not install the fix.

## Notes on the brief

The brief is in [docs/brief.md](docs/brief.md). Section references were checked against the published TUF specification (version 1.0.37); the DOI checks are in [docs/doi-verification.json](docs/doi-verification.json).

## Performance

Everything runs on the main thread. The repository's history to hour 720 — some 60 timestamps and their snapshots — is signed once per page; the key-compromise table signs the attacker's files for seven key sets and takes about a second.

## Non-goals

Delegated targets roles, hashed bin delegations, consistent snapshots, multiple repositories (TAP 4), Uptane's director, and real networks.

## Further Reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **The specification.** Justin Cappos, Trishank Karthik Kuppusamy, Joshua Lock, Marina Moore and Lukas Pühringer (eds.), “The Update Framework Specification,” version 1.0.37, October 2026. [TUF specification](https://theupdateframework.github.io/specification/latest/). Roles and an ordinary update: Section 2.1, Roles and PKI, defines the four top-level roles, and Section 5 the client workflow this exhibit runs: update root (5.3), then timestamp (5.4), snapshot (5.5) and targets (5.6), then fetch the target, downloading no more than its listed length, and check its hashes (5.7). Signed is not enough: Section 1.5.2 lists the attacks TUF is built to stop, among them arbitrary installation, rollback, indefinite freeze and mix-and-match — the rows of this table. Key compromise: Section 6.1 recommends storing every key offline except the timestamp key, which must sign continually. Many deployments, PyPI’s PEP 458 among them, keep the snapshot key online as well, as this repository does; the exhibit attacks that split key by key. Rotating keys: Section 6.1: a new root is signed by a threshold of the old root keys and of its own, and Section 5.3 has the client accept root versions one at a time on exactly that rule; a new root can replace any compromised top-level key. The freeze window: Section 5.4: a timestamp with the trusted version means nothing changed, and the client stops without error; the expiry checks bound how long that can be replayed. The window is the timestamp’s lifetime, a choice the repository makes. Challenge: The client rules the game applies: version checks against what is trusted, the hashes and versions each file must have as listed by the file above it, and expiry against the current time.
- **Attacks by malicious mirrors.** Justin Cappos, Justin Samuel, Scott Baker and John H. Hartman, “A Look in the Mirror: Attacks on Package Managers,” ACM CCS 2008, pp. 565–574. [doi:10.1145/1455770.1455841](https://doi.org/10.1145/1455770.1455841). Signed is not enough: Studied ten package managers and found every one open to a malicious mirror or man in the middle, signed metadata notwithstanding: replaying old signed files holds clients on outdated, vulnerable packages. The authors obtained official mirror status at all five distributions they tried. The freeze window: The replay attack this window bounds: a mirror that keeps serving old signed metadata hides every later update from the client. Challenge: The attacker the game plays: a mirror with no keys, choosing which signed files to serve.
- **Origin of TUF.** Justin Samuel, Nick Mathewson, Justin Cappos and Roger Dingledine, “Survivable Key Compromise in Software Update Systems,” ACM CCS 2010, pp. 61–72. [doi:10.1145/1866307.1866315](https://doi.org/10.1145/1866307.1866315). Roles and an ordinary update: Introduces TUF: responsibility split across roles with separate keys and thresholds, so that the key that must stay online signs the least. Key compromise: Asks what each stolen key lets an attacker do, and designs the roles so that a compromise of the online keys alone cannot install arbitrary software: it can at most hold clients back until signatures it cannot renew expire. Rotating keys: Survivable key compromise: revocation goes through the root role, whose threshold of offline keys an attacker holding fewer keys cannot meet.
- **Snapshot metadata and rollback.** Trishank Karthik Kuppusamy, Vladimir Diaz and Justin Cappos, “Mercury: Bandwidth-Effective Prevention of Rollback Attacks Against Community Repositories,” USENIX ATC 2017. [USENIX](https://www.usenix.org/conference/atc17/technical-sessions/presentation/kuppusamy). Signed is not enough: Snapshot metadata is what stops rollback and mix-and-match across many packages; Mercury shows it can list version numbers alone and still prevent rollbacks, at a fraction of the bandwidth.

<!-- END GENERATED FURTHER READING -->

## Related Demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [PKI Chain](https://systemslibrarian.github.io/crypto-lab-pki-chain/)
- [Key Lifecycle](https://systemslibrarian.github.io/crypto-lab-key-lifecycle/)
- [Signed Bytes](https://systemslibrarian.github.io/crypto-lab-signed-bytes/)
- [Log Forge](https://systemslibrarian.github.io/crypto-lab-log-forge/)
- [FROST Threshold](https://systemslibrarian.github.io/crypto-lab-frost-threshold/)

<!-- END GENERATED RELATED DEMOS -->

## Challenge and Python kit

The final tab uses the shared Challenge component and self-hosted Pyodide. You run a download mirror with no keys; your Python `forge(oracle)` calls `oracle.observe()` once and returns `{"timestamp": v, "snapshot": v, "targets": v}`, versions the repository has published. You win when the client ends the update on anything but the fix, 1.4.2, without refusing it.

- **One signed package list:** replay the list the client has — success 1.
- **TUF without expiry checks:** replay the client's own metadata — success 1.
- **Full TUF, hours 600 to 615:** the replay works until the trusted timestamp expires at hour 612 — success 12/16.
- **Full TUF, hours 700 to 715:** nothing works — success 0.

Download `tuf-update-python-kit.zip` from the panel for `oracle.py`, `run_game.py`, the starter, worked solutions, shared fixtures and native tests. The contract and derivations are in [docs/attack-challenge.md](docs/attack-challenge.md).

---

*One of the browser demos in the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
