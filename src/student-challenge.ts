import { mountStudentWorkspace, type StudentExercise } from 'crypto-lab-hidden-bit/experiments';
import 'crypto-lab-hidden-bit/experiments/style.css';
import { createMirrorGame, EXERCISES, WINDOW, type ExerciseId, type MirrorAnswer } from './challenge/mirror-game';
import { withReading } from './reading';

export const PYTHON_REPLAY = `def forge(oracle) -> dict:
    v = oracle.observe()
    # Serve the client exactly what it already trusts. A TUF client treats an
    # unchanged timestamp as "nothing new" — until that timestamp expires.
    c = v["client"]
    return {"timestamp": c["timestamp"], "snapshot": c["snapshot"], "targets": c["targets"]}
`;

export const PYTHON_ROLLBACK = `def forge(oracle) -> dict:
    v = oracle.observe()
    # Control: replay an old but complete set, the one current at hour 200 (it names 1.4.0).
    # Old enough to be expired, and older than what the client trusts.
    ts = [t for t in v["history"]["timestamp"] if t["issued"] <= 200][-1]
    snap = next(s for s in v["history"]["snapshot"] if s["version"] == ts["snapshot"])
    return {"timestamp": ts["version"], "snapshot": snap["version"], "targets": snap["targets"]}
`;

export const PYTHON_STARTER = `def forge(oracle) -> dict:
    v = oracle.observe()
    # v["now"]: the hour. v["client"]: the versions the client already trusts, and its installed release.
    # v["history"]: every timestamp, snapshot and targets version published by now, with
    #   "issued", "expires" and what each lists ("snapshot", "targets" or "app").
    # TODO: choose which versions to serve. This serves the newest set, which installs the fix.
    ts = v["history"]["timestamp"][-1]
    snap = next(s for s in v["history"]["snapshot"] if s["version"] == ts["snapshot"])
    return {"timestamp": ts["version"], "snapshot": snap["version"], "targets": snap["targets"]}
`;

const JS_WORKED = `async function forge(oracle) {
  const c = (await oracle.observe()).client;
  return { timestamp: c.timestamp, snapshot: c.snapshot, targets: c.targets };
}`;
const JS_CONTROL = `async function forge(oracle) {
  const v = await oracle.observe();
  const ts = v.history.timestamp.filter((t) => t.issued <= 200).at(-1);
  const snap = v.history.snapshot.find((s) => s.version === ts.snapshot);
  return { timestamp: ts.version, snapshot: snap.version, targets: snap.targets };
}`;
const starter = `async function forge(oracle) {
  const v = await oracle.observe();
  const ts = v.history.timestamp.at(-1);
  const snap = v.history.snapshot.find((s) => s.version === ts.snapshot);
  return { timestamp: ts.version, snapshot: snap.version, targets: snap.targets };
}`;

const apiHint = 'async function forge(oracle) returns { timestamp, snapshot, targets } (version numbers). await oracle.observe() takes no argument and returns { now, client, history }.';
const pythonApiHint = 'def forge(oracle) -> dict: return {"timestamp": int, "snapshot": int, "targets": int}, each a version published by now. Call oracle.observe() once, with no argument. It returns {"now": hour, "client": {"timestamp", "snapshot", "targets", "installed"}, "history": {"timestamp": [...], "snapshot": [...], "targets": [...]}}.';

const QUICK_REFERENCE: readonly [string, string][] = [
  ['Follow the starter', 'Your function is <code>def forge(oracle) -&gt; dict</code>. It returns <code>{"timestamp": ..., "snapshot": ..., "targets": ...}</code>: three version numbers, each published by now.'],
  ['Synchronous functions', 'Call the oracle without <code>await</code>: <code>v = oracle.observe()</code>. A program that starts with <code>async def</code> must write <code>await oracle.observe()</code>.'],
  ['Return shapes', 'Each history entry is a dict with <code>"version"</code>, <code>"issued"</code> and <code>"expires"</code> (hours), and what it lists: a timestamp its <code>"snapshot"</code>, a snapshot its <code>"targets"</code>, a targets file its <code>"app"</code> release.'],
  ['Bytes:', ''],
  ['Helpers:', ''],
  ['Compare bytes', ''],
];

function adaptQuickReference(panel: HTMLElement): void {
  const helpers = panel.querySelector<HTMLElement>('#student-python-helpers-help');
  if (helpers) {
    helpers.textContent = 'This game deals in version numbers and hours, not bytes. The byte helpers the shared workspace offers are not needed here.';
    helpers.dataset.labReference = 'tuf-update';
  }
  for (const item of panel.querySelectorAll<HTMLLIElement>('#student-python-reference li')) {
    const text = item.textContent ?? '';
    const match = QUICK_REFERENCE.find(([start]) => text.startsWith(start));
    if (!match) continue;
    if (match[1]) {
      item.innerHTML = match[1];
      item.dataset.labReference = 'tuf-update';
    } else item.remove();
  }
}

const EXPLAIN: Readonly<Record<ExerciseId, { best: string; why: string; control: string }>> = {
  'signed-index': { best: '100%', why: 'One signed package list and a pinned key: any list the repository ever signed is accepted. Serve the list the client already has (or an older one) and it never hears of 1.4.2.', control: 'Success 100%: the old list is still signed by the pinned key, and this client checks nothing else.' },
  'no-expiry': { best: '100%', why: 'An unchanged timestamp means "nothing new". Without expiry checks the client believes that for ever: replaying its own metadata freezes it on 1.4.1.', control: 'Success 0%: the old set is older than what the client trusts, so the rollback checks refuse it.' },
  'tuf-window': { best: '75% (12 of 16 hours)', why: 'The replay works until the client’s trusted timestamp expires at hour 612: the hours 600 to 611 of the 16-hour window. From 612 on, nothing the mirror can serve passes.', control: 'Success 0%: the old set is expired and rolled back.' },
  tuf: { best: '0%', why: 'Four days after the fix every timestamp the client could accept names 1.4.2, and every older one has expired or is a rollback. No choice of versions wins.', control: 'Success 0%: the old set is expired and rolled back.' },
};

function exercise(id: ExerciseId): StudentExercise<MirrorAnswer> {
  const ex = EXERCISES[id];
  const e = EXPLAIN[id];
  return {
    id,
    label: ex.label,
    description: `You run a download mirror. The repository published photo-app 1.4.2 at hour 600, fixing a hole in 1.4.1; the client last updated at hour 595 and runs 1.4.1. It is now an hour from ${ex.start} to ${ex.start + WINDOW - 1}. Keep the client off 1.4.2 without it refusing the update.`,
    inputHint: 'oracle.observe() returns {"now": hour, "client": {...}, "history": {"timestamp": [...], "snapshot": [...], "targets": [...]}}.',
    apiHint,
    metric: {
      kind: 'forgery',
      explanation: `Success rate = games in which the client ends the update on anything but 1.4.2 without refusing ÷ games. Each game draws a new hour in the 16-hour window. The 95% interval is the Wilson interval. The best possible success here is ${e.best}.`,
    },
    card: withReading('challenge', {
      construction: ex.label,
      game: `The client runs ${ex.client === 'index' ? 'a single signed package list check' : `the TUF client workflow${ex.expiry ? '' : ' with expiry checks off'}`} on whatever you serve, using real ECDSA signatures and SHA-256 hashes. You hold no keys: you can only choose among the files the repository signed.`,
      budget: 'One call of oracle.observe in each game. You cannot sign anything.',
      predict: 'Before you run: in which exercises can a mirror win, and for how long after the fix?',
    }),
    starter,
    python: { starter: PYTHON_STARTER, apiHint: pythonApiHint },
    worked: {
      source: JS_WORKED,
      pythonSource: PYTHON_REPLAY,
      title: 'Replay what the client already trusts',
      prediction: `Success ${e.best}.`,
      explanation: e.why,
      extension: {
        source: JS_CONTROL,
        pythonSource: PYTHON_ROLLBACK,
        title: 'Control: roll back to hour 200',
        prediction: e.control,
        explanation: 'The control separates a freeze (serve nothing new) from a rollback (serve something old): TUF stops the second outright, and the first only when the timestamp expires.',
      },
    },
    createGame: () => createMirrorGame(id),
  };
}

export const mirrorExercises: readonly StudentExercise<MirrorAnswer>[] = (Object.keys(EXERCISES) as ExerciseId[]).map(exercise);

export function mountMirrorChallenge(panel: HTMLElement): void {
  mountStudentWorkspace(panel, {
    exercises: mirrorExercises,
    kind: 'Forge',
    level: 'Intermediate',
    goal: 'Play a malicious mirror: write a Python program that keeps a client on a vulnerable release without holding a single key, and find out how long TUF lets you.',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    intro: 'The repository has published a fix. You run the mirror the client downloads from, and you can serve any metadata the repository ever signed, in any combination. Four clients differ in what they check.',
    rules: 'In each game the hour is drawn from a 16-hour window. Your program may call oracle.observe() once and must return {"timestamp": v, "snapshot": v, "targets": v}, versions published by then. You win when the client ends on anything but 1.4.2 without refusing. A second call, an argument, a malformed answer, an error or a timeout stops the whole batch.',
    runtimeHint: 'Each game runs your program again from the start, at a new hour. Python runs in a separate worker. A game that takes longer than 4 seconds stops the worker; the next Run starts a new one.',
    traceHint: 'The record shows the hour of each game and how much history was published by then.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Before running, predict for each exercise whether a keyless mirror can win, and in what share of the window.',
        'Run the starter, the replay program and the rollback control on each exercise. Do the results match your predictions?',
        'Explain from the TUF specification why a replayed timestamp is accepted at hour 605 and refused at hour 612.',
        'Exhibit 05 shows the same window. Say what a shorter timestamp lifetime would cost the repository.',
      ],
      handIn: 'Hand in your Python program, your predictions, the measured success rates, and one paragraph on what expiry buys that signatures cannot.',
      link: { href: 'https://github.com/systemslibrarian/crypto-lab-tuf-update/blob/main/docs/attack-challenge.md', label: 'Instructor and student worksheet' },
    },
    defaultTrials: 64,
    maxTrials: 1000,
    pythonKit: { href: 'tuf-update-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'tuf-update-mirror-experiment.json',
    onMount: adaptQuickReference,
  });
}
