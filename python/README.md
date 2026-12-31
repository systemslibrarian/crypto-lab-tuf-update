# Secure Software Updates — Python kit

Play a malicious mirror against a software-update client, in plain Python.

```bash
python run_game.py starters/serve.py --exercise tuf-window
python run_game.py solutions/replay.py --exercise tuf-window --trials 64
python -m unittest discover -s tests -v
```

Your program defines `def forge(oracle) -> dict:`. It calls `oracle.observe()`
once and returns `{"timestamp": v, "snapshot": v, "targets": v}`, three version
numbers the repository has published by the game's hour. You win when the
client ends the update on anything but the fix, 1.4.2, without refusing it.

As on the page, your program runs in a separate Python process. It receives an
oracle with the method `observe` and nothing else. A second call, an argument,
a malformed answer, an exception or more than 4 seconds ends the whole run.

## Exercises

- `signed-index`: one signed package list and a pinned key, hours 700–715.
- `no-expiry`: TUF with its expiry checks off, hours 700–715.
- `tuf-window`: full TUF, hours 600–615 — just after the fix.
- `tuf`: full TUF, hours 700–715.

## Files

- `labkit/game.py` — the game. The page runs the real TUF client with real
  signatures; this kit decides from the numbers, since a keyless mirror can
  only serve validly signed files. `decide()` writes out the client's rules.
- `fixtures/history.json` — the published history's numbers; `fixtures/cases.json`
  — 80 cases the page's real client decided, which `decide()` must match.
- `starters/serve.py` — serves the newest set (and so installs the fix).
- `solutions/replay.py` — replays the client's own metadata: success 1, 1, 12/16, 0.
- `solutions/rollback.py` — the control: replays the set current at hour 200.
  It wins only `signed-index`, where any old signed list is accepted.
