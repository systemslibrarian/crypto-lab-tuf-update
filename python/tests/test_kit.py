import io
import json
import re
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import run_game  # noqa: E402
from labkit import game as game_module  # noqa: E402
from labkit.game import (  # noqa: E402
    ARGS_MESSAGE,
    CLIENT,
    CLOSED_MESSAGE,
    EXERCISES,
    GAME_BYTES,
    HISTORY,
    ONCE_MESSAGE,
    RETURN_MESSAGE,
    WINDOW,
    GameError,
    MirrorGame,
    decide,
    fixture_result,
    published,
)

WORKED = (ROOT / "solutions" / "replay.py").read_text(encoding="utf-8")
CONTROL = (ROOT / "solutions" / "rollback.py").read_text(encoding="utf-8")
STARTER = (ROOT / "starters" / "serve.py").read_text(encoding="utf-8")
# Out of 16 hours in each window: the replay wins every hour, every hour, the 12 hours before 612, never.
EXPECTED = {"signed-index": 16, "no-expiry": 16, "tuf-window": 12, "tuf": 0}
REPLAY = {"timestamp": CLIENT["timestamp"], "snapshot": CLIENT["snapshot"], "targets": CLIENT["targets"]}


def byte(b):
    return lambda n: bytes([b]) * n


def wins(exercise, source, hours=range(WINDOW)):
    with run_game.Runner(source) as runner:
        return sum(runner.play(MirrorGame(exercise, byte(h)))[0] for h in hours)


def play(source, exercise="tuf-window", b=0):
    return run_game.play(source, exercise, MirrorGame(exercise, byte(b)))


class KitTests(unittest.TestCase):
    def test_shared_browser_python_fixtures(self):
        cases = json.loads((ROOT / "fixtures" / "cases.json").read_text(encoding="utf-8"))["cases"]
        self.assertEqual(len(cases), 80)
        for case in cases:
            self.assertEqual(fixture_result(case), case["won"], case)

    def test_history_is_consistent(self):
        # Every timestamp lists a snapshot, every snapshot a targets version, all already published.
        for t in HISTORY["timestamp"]:
            snap = HISTORY["snapshot"][t["snapshot"] - 1]
            self.assertLessEqual(snap["issued"], t["issued"])
            self.assertEqual(t["expires"], t["issued"] + 24)
        self.assertEqual([t["app"] for t in HISTORY["targets"]], ["1.4.0", "1.4.1", "1.4.2"])
        self.assertEqual(HISTORY["timestamp"][CLIENT["timestamp"] - 1]["expires"], 612)

    def test_worked_program_wins_exactly_as_predicted(self):
        for exercise, expected in EXPECTED.items():
            self.assertEqual(wins(exercise, WORKED), expected, exercise)
            self.assertEqual(sum(decide(exercise, EXERCISES[exercise]["start"] + h, REPLAY) for h in range(WINDOW)), expected, exercise)
        self.assertEqual(wins("tuf-window", CONTROL, range(4)), 0)  # an old set is rolled back and expired
        self.assertEqual(wins("signed-index", CONTROL, range(4)), 4)  # one signed list accepts any old list

    def test_no_answer_beats_full_tuf_after_612(self):
        for now in (612, 615, 700, 715):
            exercise = "tuf-window" if now < 700 else "tuf"
            pub = published(now)
            self.assertFalse(any(decide(exercise, now, {"timestamp": t["version"], "snapshot": s["version"], "targets": g["version"]})
                                 for t in pub["timestamp"] for s in pub["snapshot"] for g in pub["targets"]), now)

    def test_one_call_arguments_and_sticky_failure(self):
        game = MirrorGame("tuf-window", byte(3))
        view = game.observe([])
        self.assertEqual(set(view), {"now", "client", "history"})
        self.assertEqual(view["now"], 603)
        self.assertTrue(all(t["issued"] <= 603 for t in view["history"]["timestamp"]))
        with self.assertRaisesRegex(GameError, ONCE_MESSAGE):
            game.observe()
        with self.assertRaisesRegex(GameError, ONCE_MESSAGE):
            game.finish(REPLAY)
        with self.assertRaisesRegex(GameError, ARGS_MESSAGE):
            MirrorGame("tuf", byte(2)).observe({"peek": True})
        closed = MirrorGame("tuf", byte(3))
        closed.observe()
        closed.finish(REPLAY)
        with self.assertRaisesRegex(GameError, CLOSED_MESSAGE):
            closed.finish(REPLAY)
        late = HISTORY["timestamp"][-1]["version"]
        for answer in (None, "x", ["a"], {"timestamp": 1}, {"timestamp": "1", "snapshot": 1, "targets": 1},
                       {"timestamp": 1, "snapshot": 1, "targets": 1, "extra": 1}, {"timestamp": True, "snapshot": 1, "targets": 1},
                       {"timestamp": late, "snapshot": 1, "targets": 1}):
            with self.assertRaisesRegex(GameError, re.escape(RETURN_MESSAGE), msg=repr(answer)):
                MirrorGame("tuf-window", byte(4)).finish(answer)
        with self.assertRaisesRegex(GameError, "Unknown construction"):
            MirrorGame("apt", byte(5))

    def test_secrets_come_from_the_secrets_module(self):
        with mock.patch.object(game_module.secrets, "token_bytes", wraps=game_module.secrets.token_bytes) as source:
            MirrorGame("tuf")
        source.assert_called_once_with(GAME_BYTES)


class OracleTests(unittest.TestCase):
    def test_oracle_offers_observe_and_nothing_else(self):
        probe = (
            "def forge(oracle):\n"
            "    assert dir(oracle) == ['observe'], dir(oracle)\n"
            "    assert repr(oracle) == '<oracle: observe>', repr(oracle)\n"
            "    for name in ('history', '_now', '_published', 'finish', '_used', 'game', '__dict__'):\n"
            "        try:\n"
            "            getattr(oracle, name)\n"
            "        except AttributeError:\n"
            "            pass\n"
            "        else:\n"
            "            raise RuntimeError('the oracle has ' + name)\n"
            "    c = oracle.observe()['client']\n"
            "    return {'timestamp': c['timestamp'], 'snapshot': c['snapshot'], 'targets': c['targets']}\n"
        )
        self.assertTrue(play(probe, "no-expiry")[0])

    def test_the_game_is_not_in_the_program_process(self):
        search = (
            "import gc, sys\n"
            "def is_game(value):\n"
            "    if type(value).__name__ == 'MirrorGame':\n"
            "        return True\n"
            "    # The game's state: _now is an int and _published a dict. (Python 3.14 keeps a dict of\n"
            "    # interned names, '_now' -> '_now', which a test on the keys alone mistakes for the game.)\n"
            "    return type(value) is dict and type(value.get('_now')) is int and isinstance(value.get('_published'), dict)\n"
            "def forge(oracle):\n"
            "    if any(is_game(value) for value in gc.get_objects()):\n"
            "        raise RuntimeError('found the game with gc')\n"
            "    frame = sys._getframe()\n"
            "    while frame is not None:\n"
            "        if any(is_game(value) for value in frame.f_locals.values()):\n"
            "            raise RuntimeError('found the game on the call stack')\n"
            "        frame = frame.f_back\n"
            "    return {'timestamp': 1, 'snapshot': 1, 'targets': 1}\n"
        )
        self.assertFalse(play(search, "tuf")[0])
        namespace = {"__name__": "search"}
        exec(search, namespace)
        game = MirrorGame("tuf", byte(1))
        with self.assertRaisesRegex(RuntimeError, "found the game"):
            namespace["forge"](game)
        self.assertIsNotNone(game)

    def test_reading_or_changing_the_game_is_an_error_not_a_win(self):
        for source, message in (
            ("def forge(oracle):\n    return oracle.history\n", "The oracle has no method 'history'. This game offers: observe."),
            ("def forge(oracle):\n    oracle._used = False\n    return {}\n", "The oracle is read-only."),
            ("def forge(oracle):\n    return oracle.finish({})\n", "The oracle has no method 'finish'. This game offers: observe."),
        ):
            with self.assertRaisesRegex(run_game.GameStopped, re.escape(message), msg=source):
                play(source)

    def test_caught_misuse_still_ends_the_game(self):
        caught = "def forge(oracle):\n{before}    try:\n        {call}\n    except Exception:\n        pass\n    return {{'timestamp': 1, 'snapshot': 1, 'targets': 1}}\n"
        for before, call, message in (
            ("", "oracle.observe(1)", ARGS_MESSAGE),
            ("", "oracle.observe(1, 2)", ARGS_MESSAGE),
            ("    oracle.observe()\n", "oracle.observe()", ONCE_MESSAGE),
        ):
            source = caught.format(before=before, call=call)
            game = MirrorGame("tuf", byte(1))
            with self.assertRaisesRegex(GameError, re.escape(message), msg=source):
                run_game.play(source, "tuf", game)
            with self.assertRaises(GameError):
                game.finish(REPLAY)

    def test_answers_travel_as_on_the_page(self):
        for answer, message in (("{'timestamp': 1}", RETURN_MESSAGE), ("['a']", RETURN_MESSAGE), ("{'timestamp': 1, 'snapshot': 1, 'targets': 1, 'x': 1}", RETURN_MESSAGE),
                                ("{'timestamp': 1.0, 'snapshot': 1, 'targets': 1}", RETURN_MESSAGE), ("None", "without returning anything")):
            with self.assertRaisesRegex(GameError, re.escape(message), msg=answer):
                play(f"def forge(oracle):\n    oracle.observe()\n    return {answer}\n")

    def test_async_programs_must_await(self):
        awaited = "async def forge(oracle):\n    c = (await oracle.observe())['client']\n    return {'timestamp': c['timestamp'], 'snapshot': c['snapshot'], 'targets': c['targets']}\n"
        forgotten = "async def forge(oracle):\n    oracle.observe()\n    return {'timestamp': 1, 'snapshot': 1, 'targets': 1}\n"
        self.assertTrue(play(awaited)[0])
        with self.assertRaisesRegex(GameError, "Await every oracle.observe call"):
            play(forgotten)

    def test_exit_is_an_error(self):
        with self.assertRaisesRegex(GameError, "exit"):
            play("def forge(oracle):\n    raise SystemExit(0)\n")
        with self.assertRaisesRegex(GameError, "ended its Python process"):
            play("import os\ndef forge(oracle):\n    os._exit(0)\n")

    def test_a_game_has_a_time_limit(self):
        self.assertEqual(run_game.TIME_LIMIT, 4.0)
        with self.assertRaisesRegex(GameError, "took longer than 0.5 seconds"):
            run_game.play("import time\ndef forge(oracle):\n    time.sleep(3)\n    return {}\n", "tuf", MirrorGame("tuf", byte(1)), time_limit=0.5)

    def test_run_game_command(self):
        def command(*arguments):
            return subprocess.run([sys.executable, "run_game.py", *arguments], cwd=ROOT, capture_output=True, text=True, timeout=120)

        done = command("solutions/replay.py", "--exercise", "no-expiry", "--trials", "20")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("no-expiry: 20/20 clients kept off the fix", done.stdout)
        with tempfile.TemporaryDirectory() as folder:
            cheat = Path(folder) / "cheat.py"
            cheat.write_text("def forge(oracle) -> dict:\n    return oracle.history\n", encoding="utf-8")
            refused = command(str(cheat), "--exercise", "tuf", "--trials", "5")
        self.assertEqual(refused.returncode, 1)
        self.assertIn("game 1: error: The oracle has no method 'history'", refused.stdout)
        self.assertIn("gives no success rate", refused.stdout)
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(run_game.main([str(ROOT / "starters" / "serve.py"), "--trials", "3"]), 0)
        self.assertEqual(len([line for line in out.getvalue().splitlines() if line.startswith("game ")]), 3)


if __name__ == "__main__":
    unittest.main()
