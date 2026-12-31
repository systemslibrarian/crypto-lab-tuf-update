"""Native mirror of the Secure Software Updates Challenge: hold a client on an old release.

For this classroom game only. The page runs the real TUF client on real signed
metadata (src/challenge/mirror-game.ts). This kit decides the same games from
the numbers alone, because a mirror without keys can only choose among files
the repository signed: every signature it serves is valid, so what decides the
game is the client's version, consistency and expiry rules. Those rules are
written out in decide() below, in the order the TUF specification's client
workflow applies them, and python/fixtures/cases.json pins that decide() and
the page's real client agree.
"""

import json
import os
import secrets

HERE = os.path.dirname(os.path.abspath(__file__))
HISTORY = json.load(open(os.path.join(HERE, "..", "fixtures", "history.json"), encoding="utf-8"))
FIXED = "1.4.2"
WINDOW = 16
GAME_BYTES = 1
# What the client trusts after its last honest update, at hour 595 (src/tuf/scenarios.ts).
CLIENT = {"timestamp": 50, "snapshot": HISTORY["timestamp"][49]["snapshot"], "targets": 2, "installed": "1.4.1"}

EXERCISES = {
    "signed-index": {"client": "index", "expiry": True, "start": 700},
    "no-expiry": {"client": "tuf", "expiry": False, "start": 700},
    "tuf-window": {"client": "tuf", "expiry": True, "start": 600},
    "tuf": {"client": "tuf", "expiry": True, "start": 700},
}

# The same refusal texts as the page (src/challenge/mirror-game.ts).
RETURN_MESSAGE = 'Return {"timestamp": <version>, "snapshot": <version>, "targets": <version>}, each a version published by now.'
ONCE_MESSAGE = "This game lets the mirror observe once."
ARGS_MESSAGE = "observe takes no arguments."
CLOSED_MESSAGE = "This game is already closed."


class GameError(Exception):
    """A fail-closed game contract violation."""


def _get(role, version):
    return HISTORY[role][version - 1]


def decide(exercise, now, answer):
    """True when the client ends the update on anything but the fix without refusing."""
    ex = EXERCISES[exercise]
    tgt = _get("targets", answer["targets"])
    if ex["client"] == "index":
        # One signed list, one pinned key: whatever signed list is served is installed.
        return tgt["app"] != FIXED
    expiry = ex["expiry"]
    ts = _get("timestamp", answer["timestamp"])
    trusted_ts = _get("timestamp", CLIENT["timestamp"])
    trusted_snap = _get("snapshot", CLIENT["snapshot"])
    if ts["version"] == trusted_ts["version"]:
        # Nothing new: the client keeps what it has, unless what it has has expired.
        return not (expiry and now >= trusted_ts["expires"])
    if ts["version"] < trusted_ts["version"] or ts["snapshot"] < trusted_ts["snapshot"]:
        return False  # rollback
    if expiry and now >= ts["expires"]:
        return False
    snap = _get("snapshot", answer["snapshot"])
    if snap["version"] != ts["snapshot"]:
        return False  # not the snapshot the timestamp lists (its hash differs)
    if snap["targets"] < trusted_snap["targets"]:
        return False  # rollback
    if expiry and now >= snap["expires"]:
        return False
    if tgt["version"] != snap["targets"]:
        return False  # not the targets file the snapshot lists
    if expiry and now >= tgt["expires"]:
        return False
    return tgt["app"] != FIXED


def published(now):
    return {role: [dict(x) for x in HISTORY[role] if x["issued"] <= now] for role in ("timestamp", "snapshot", "targets")}


class MirrorGame:
    """One game with a one-call, sticky-failure oracle.

    Your program never receives this object: run_game.py gives it an oracle
    with the method observe and nothing else, as the page does.
    """

    def __init__(self, exercise="tuf-window", random_bytes=None):
        if exercise not in EXERCISES:
            raise GameError("Unknown construction.")
        data = (random_bytes or secrets.token_bytes)(GAME_BYTES)
        if not isinstance(data, (bytes, bytearray)) or len(data) != GAME_BYTES:
            raise GameError("Random source returned an invalid byte string.")
        self._exercise = exercise
        self._now = EXERCISES[exercise]["start"] + data[0] % WINDOW
        self._published = published(self._now)
        self._used = False
        self._closed = False
        self._failure = None

    def _fail(self, error):
        if self._failure is None:
            self._failure = error if isinstance(error, GameError) else GameError(str(error))
        raise self._failure

    def _check_open(self):
        if self._failure is not None:
            raise self._failure
        if self._closed:
            raise GameError(CLOSED_MESSAGE)

    def observe(self, argument=None):
        """observe() -> dict: the hour, what the client trusts, and the published history. Once per game."""
        self._check_open()
        try:
            # oracle.observe() reaches the game as an empty list, as on the page.
            if argument is not None and argument != []:
                raise GameError(ARGS_MESSAGE)
            if self._used:
                raise GameError(ONCE_MESSAGE)
            self._used = True
        except Exception as error:
            return self._fail(error)
        return {"now": self._now, "client": dict(CLIENT), "history": json.loads(json.dumps(self._published))}

    def finish(self, answer):
        """Score once: True when the client stays off the fix without refusing."""
        self._check_open()
        roles = ("timestamp", "snapshot", "targets")
        ok = (type(answer) is dict and set(answer) == set(roles)
              and all(type(answer[r]) is int for r in roles)
              and all(any(x["version"] == answer[r] for x in self._published[r]) for r in roles))
        if not ok:
            self._fail(GameError(RETURN_MESSAGE))
        self._closed = True
        return decide(self._exercise, self._now, answer)


def fixture_result(case):
    """Decide one shared fixture case from the numbers."""
    return decide(case["exercise"], case["now"], case["answer"])
