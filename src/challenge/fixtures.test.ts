/**
 * Shared browser/Python fixtures. history.json is the numeric skeleton of the signed history
 * the game serves from; cases.json pins, for a spread of hours and answers, whether the REAL
 * client (signatures, hashes and all) lets the mirror win. The Python kit decides the same
 * cases from the numbers alone and must agree with every one.
 * Regenerate with WRITE_FIXTURES=1 npx vitest run src/challenge/fixtures.test.ts.
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { EXERCISES, WINDOW, gameHistory, runClient, skeletonOf, type ExerciseId, type MirrorAnswer } from './mirror-game';

interface Case { exercise: ExerciseId; now: number; answer: MirrorAnswer; won: boolean }
const HISTORY = resolve('python/fixtures/history.json');
const CASES = resolve('python/fixtures/cases.json');

async function computeCases(): Promise<Case[]> {
  const repo = await gameHistory();
  const sk = skeletonOf(repo);
  const at = (now: number) => {
    const ts = sk.timestamp.filter((t) => t.issued <= now);
    const last = ts[ts.length - 1];
    const snap = sk.snapshot.find((s) => s.version === last.snapshot)!;
    return { last, snap };
  };
  const out: Case[] = [];
  for (const id of Object.keys(EXERCISES) as ExerciseId[]) {
    const start = EXERCISES[id].start;
    for (const now of [start, start + 11, start + 12, start + WINDOW - 1]) {
      const { last, snap } = at(now);
      const answers: MirrorAnswer[] = [
        { timestamp: 50, snapshot: sk.timestamp[49].snapshot, targets: 2 }, // replay the client's own set
        { timestamp: last.version, snapshot: snap.version, targets: snap.targets }, // honest
        { timestamp: last.version, snapshot: snap.version, targets: 2 }, // mix-and-match
        { timestamp: 17, snapshot: sk.timestamp[16].snapshot, targets: 1 }, // rollback to hour 200
        { timestamp: last.version, snapshot: sk.timestamp[49].snapshot, targets: 2 }, // new timestamp, old snapshot
      ];
      for (const answer of answers) out.push({ exercise: id, now, answer, won: (await runClient(id, repo, answer, now)).won });
    }
  }
  return out;
}

describe('shared browser/Python fixtures', () => {
  it('history.json is the skeleton of the history the game serves', { timeout: 60_000 }, async () => {
    const sk = skeletonOf(await gameHistory());
    if (process.env.WRITE_FIXTURES) writeFileSync(HISTORY, `${JSON.stringify(sk, null, 1)}\n`);
    expect(JSON.parse(readFileSync(HISTORY, 'utf8'))).toEqual(sk);
  });

  it('cases.json: the real client gives every recorded outcome', { timeout: 300_000 }, async () => {
    const cases = await computeCases();
    if (process.env.WRITE_FIXTURES) writeFileSync(CASES, `${JSON.stringify({ cases }, null, 1)}\n`);
    const recorded = (JSON.parse(readFileSync(CASES, 'utf8')) as { cases: Case[] }).cases;
    expect(recorded).toEqual(cases);
    // Both outcomes occur in every exercise but full TUF, which no answer beats.
    for (const id of Object.keys(EXERCISES) as ExerciseId[]) {
      const wins = recorded.filter((c) => c.exercise === id && c.won).length;
      if (id === 'tuf') expect(wins).toBe(0);
      else expect(wins).toBeGreaterThan(0);
    }
  });
});
