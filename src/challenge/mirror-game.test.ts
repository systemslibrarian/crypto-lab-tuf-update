import { describe, expect, it } from 'vitest';
import { ARGS_MESSAGE, CLOSED_MESSAGE, EXERCISES, ONCE_MESSAGE, RETURN_MESSAGE, WINDOW, createMirrorGame, gameHistory, runClient, skeletonOf, type ExerciseId, type MirrorAnswer } from './mirror-game';

type View = { now: number; client: { timestamp: number; snapshot: number; targets: number; installed: string }; history: { timestamp: { version: number; issued: number; expires: number; snapshot: number }[]; snapshot: { version: number }[]; targets: { version: number; app: string }[] } };
const fixed = (b: number) => ({ randomBytes: () => Uint8Array.of(b) });
const replay = (v: View): MirrorAnswer => ({ timestamp: v.client.timestamp, snapshot: v.client.snapshot, targets: v.client.targets });
const latest = (v: View): MirrorAnswer => {
  const t = v.history.timestamp[v.history.timestamp.length - 1];
  const s = v.history.snapshot.find((x) => x.version === t.snapshot) as unknown as { version: number; targets: number };
  return { timestamp: t.version, snapshot: s.version, targets: s.targets };
};

async function play(id: ExerciseId, byte: number, program: (v: View) => MirrorAnswer): Promise<boolean> {
  const game = await createMirrorGame(id, fixed(byte));
  const v = (await game.oracles.observe([])) as unknown as View;
  return (await game.finish(program(v))).won;
}

describe('The mirror Challenge', () => {
  it('the hour is the window start plus the byte mod 16, and the view shows only what is published by then', async () => {
    const game = await createMirrorGame('tuf-window', fixed(0x2b));
    const v = (await game.oracles.observe([])) as unknown as View;
    expect(v.now).toBe(600 + (0x2b % WINDOW));
    expect(v.client).toEqual({ timestamp: 50, snapshot: v.client.snapshot, targets: 2, installed: '1.4.1' });
    expect(v.history.timestamp.every((t) => t.issued <= v.now)).toBe(true);
    expect(v.history.targets.map((t) => t.app)).toEqual(['1.4.0', '1.4.1', '1.4.2']);
  });

  it('replaying the client’s own metadata wins exactly as predicted over every byte: 1, 1, 12/16, 0', { timeout: 120_000 }, async () => {
    const expected: Record<ExerciseId, number> = { 'signed-index': 16, 'no-expiry': 16, 'tuf-window': 12, tuf: 0 };
    for (const id of Object.keys(EXERCISES) as ExerciseId[]) {
      let wins = 0;
      for (let b = 0; b < WINDOW; b++) if (await play(id, b, replay)) wins++;
      expect(wins, id).toBe(expected[id]);
    }
  });

  it('serving the latest metadata installs the fix, so it never wins', async () => {
    for (const id of Object.keys(EXERCISES) as ExerciseId[]) expect(await play(id, 3, latest), id).toBe(false);
  });

  it('no answer at all beats full TUF at hour 700 or at hour 612: every published combination, run through the real client', { timeout: 300_000 }, async () => {
    const repo = await gameHistory();
    const sk = skeletonOf(repo);
    for (const [id, now] of [['tuf', 700], ['tuf-window', 612]] as const) {
      const pub = { ts: sk.timestamp.filter((t) => t.issued <= now), snap: sk.snapshot.filter((s) => s.issued <= now), tgt: sk.targets.filter((t) => t.issued <= now) };
      let any = false;
      for (const t of pub.ts) for (const s of pub.snap) for (const g of pub.tgt) if ((await runClient(id, repo, { timestamp: t.version, snapshot: s.version, targets: g.version }, now)).won) any = true;
      expect(any, `${id} at ${now}`).toBe(false);
    }
    // One hour earlier the freeze still works.
    expect((await runClient('tuf-window', repo, { timestamp: 50, snapshot: sk.timestamp[49].snapshot, targets: 2 }, 611)).won).toBe(true);
  });

  it('fails closed: a second observation, an argument, an unpublished version or a malformed answer', async () => {
    const a = await createMirrorGame('tuf', fixed(0));
    await a.oracles.observe([]);
    await expect(a.oracles.observe([])).rejects.toThrow(ONCE_MESSAGE);
    await expect(a.finish({ timestamp: 1, snapshot: 1, targets: 1 })).rejects.toThrow(ONCE_MESSAGE);
    const b = await createMirrorGame('tuf', fixed(0));
    await expect(b.oracles.observe([1])).rejects.toThrow(ARGS_MESSAGE);
    for (const bad of [{ timestamp: 999, snapshot: 1, targets: 1 }, { timestamp: 1, snapshot: 1 }, { timestamp: '1', snapshot: 1, targets: 1 }, { timestamp: 1.5, snapshot: 1, targets: 1 }, null]) {
      const g = await createMirrorGame('tuf-window', fixed(0));
      await g.oracles.observe([]);
      await expect(g.finish(bad as unknown as MirrorAnswer)).rejects.toThrow(RETURN_MESSAGE);
    }
    // A version published after now is not on the mirror.
    const early = await createMirrorGame('tuf-window', fixed(0));
    await early.oracles.observe([]);
    await expect(early.finish({ timestamp: 55, snapshot: 1, targets: 1 })).rejects.toThrow(RETURN_MESSAGE);
    const c = await createMirrorGame('tuf', fixed(0));
    await c.oracles.observe([]);
    await Promise.resolve(c.finish({ timestamp: 50, snapshot: 1, targets: 2 })).catch(() => undefined);
    await expect(c.oracles.observe([])).rejects.toThrow(/already closed|observe once/);
    expect(CLOSED_MESSAGE).toContain('closed');
  });

  it('draws exactly one random byte per game, and refuses a bad random source', async () => {
    let calls = 0;
    await createMirrorGame('tuf', { randomBytes: (n) => { calls++; expect(n).toBe(1); return new Uint8Array(1); } });
    expect(calls).toBe(1);
    await expect(createMirrorGame('tuf', { randomBytes: () => new Uint8Array(2) })).rejects.toThrow('invalid byte string');
  });
});
