/**
 * The Challenge: you run a download mirror, and you want a photo-app client to
 * stay on 1.4.1 — the release 1.4.2 fixes — without it noticing anything wrong.
 *
 * You hold no keys. You can serve any metadata the repository has published by
 * now: any timestamp, snapshot and targets version, in any combination.
 * oracle.observe() returns the hour, what the client already trusts, and the
 * published history (versions, issue hours, expiries and what each file lists).
 * Return {"timestamp": v, "snapshot": v, "targets": v}. You win when the client
 * ends the update on anything but 1.4.2 without refusing it.
 *
 * Each game draws one random byte: the hour is the window's start plus byte mod 16.
 * The client is the real client in src/tuf/client.ts, run on the real signed
 * metadata; the Python kit decides the same games from the numbers alone, and
 * python/fixtures/cases.json pins that the two agree.
 *
 * Exact best success: signed-index 1, no-expiry 1, tuf-window 12/16 (the
 * client's timestamp expires at hour 612), tuf 0.
 */
import type { StudentGame, StudentQuery, WireValue } from 'crypto-lab-hidden-bit/experiments';
import { TufClient, signedIndexUpdate, ALL_CHECKS, type Served, type UpdateResult } from '../tuf/client';
import { TARGET, type Repository } from '../tuf/repo';
import { CLIENT_LAST_UPDATE, FIXED, VULNERABLE, buildHistory, clientAt } from '../tuf/scenarios';

export const EXERCISES = {
  'signed-index': { client: 'index', expiry: true, start: 700, label: 'One signed package list, checked with a pinned key' },
  'no-expiry': { client: 'tuf', expiry: false, start: 700, label: 'TUF with its expiry checks switched off' },
  'tuf-window': { client: 'tuf', expiry: true, start: 600, label: 'Full TUF, in the first hours after the fix' },
  tuf: { client: 'tuf', expiry: true, start: 700, label: 'Full TUF, four days after the fix' },
} as const satisfies Record<string, { client: 'index' | 'tuf'; expiry: boolean; start: number; label: string }>;
export type ExerciseId = keyof typeof EXERCISES;
export const WINDOW = 16;
export const GAME_BYTES = 1;
/** The history the game serves from runs to the end of the last window. */
export const HISTORY_UNTIL = 720;

export interface GamePlatform {
  randomBytes(length: number): Uint8Array;
}
const webPlatform: GamePlatform = { randomBytes: (n) => crypto.getRandomValues(new Uint8Array(n)) };

export const RETURN_MESSAGE = 'Return {"timestamp": <version>, "snapshot": <version>, "targets": <version>}, each a version published by now.';
export const ONCE_MESSAGE = 'This game lets the mirror observe once.';
export const ARGS_MESSAGE = 'observe takes no arguments.';
export const CLOSED_MESSAGE = 'This game is already closed.';

export interface MirrorAnswer { readonly timestamp: number; readonly snapshot: number; readonly targets: number }

/** The numbers of the published history: what the Python kit receives, and what python/fixtures/history.json holds. */
export interface Skeleton {
  readonly timestamp: readonly { version: number; issued: number; expires: number; snapshot: number }[];
  readonly snapshot: readonly { version: number; issued: number; expires: number; targets: number }[];
  readonly targets: readonly { version: number; issued: number; expires: number; app: string }[];
}

export function skeletonOf(repo: Repository): Skeleton {
  const timestamp = repo.timestamp.map((t, i) => ({ version: t.signed.version, issued: repo.timestampIssued[i], expires: t.signed.expires, snapshot: t.signed.meta['snapshot.json'].version }));
  const firstListed = (v: number): number => timestamp.find((t) => t.snapshot === v)!.issued;
  const snapshot = repo.snapshot.map((s) => ({ version: s.signed.version, issued: firstListed(s.signed.version), expires: s.signed.expires, targets: s.signed.meta['targets.json'].version }));
  const targets = repo.targets.map((t) => ({ version: t.signed.version, issued: snapshot.find((s) => s.targets === t.signed.version)!.issued, expires: t.signed.expires, app: t.signed.targets[TARGET].custom.version }));
  return { timestamp, snapshot, targets };
}

let shared: Promise<Repository> | undefined;
/** One signed history per page: every game serves from it. */
export const gameHistory = (): Promise<Repository> => (shared ??= buildHistory(HISTORY_UNTIL));

/** Run one game's client on the chosen versions at `now`. Exported for the fixtures test. */
export async function runClient(id: ExerciseId, repo: Repository, answer: MirrorAnswer, now: number): Promise<{ won: boolean; result: UpdateResult }> {
  const ex = EXERCISES[id];
  const pick = <T>(list: readonly T[], v: number): T => list[v - 1];
  const targets = pick(repo.targets, answer.targets);
  const served: Served = { timestamp: pick(repo.timestamp, answer.timestamp), snapshot: pick(repo.snapshot, answer.snapshot), targets, file: repo.fileFor(targets) };
  const before = await clientAt(repo, CLIENT_LAST_UPDATE);
  const result = ex.client === 'index'
    ? await signedIndexUpdate(repo.root[0].signed, served, before.trusted.installed?.version)
    : await new TufClient(repo.root[0], { ...ALL_CHECKS, expiry: ex.expiry }, { ...before.trusted }).update(served, now);
  return { won: result.outcome !== 'refused' && result.installed !== FIXED, result };
}

export async function createMirrorGame(id: ExerciseId, platform: GamePlatform = webPlatform): Promise<StudentGame<MirrorAnswer>> {
  const ex = EXERCISES[id];
  if (!ex) throw new TypeError('Unknown construction.');
  const bytes = platform.randomBytes(GAME_BYTES);
  if (!(bytes instanceof Uint8Array) || bytes.length !== GAME_BYTES) throw new Error('Random source returned an invalid byte string.');
  const now = ex.start + (bytes[0] % WINDOW);
  const repo = await gameHistory();
  const sk = skeletonOf(repo);
  const before = await clientAt(repo, CLIENT_LAST_UPDATE);
  const trusted = before.trusted;
  const published = { timestamp: sk.timestamp.filter((t) => t.issued <= now), snapshot: sk.snapshot.filter((s) => s.issued <= now), targets: sk.targets.filter((t) => t.issued <= now) };
  const transcript: StudentQuery[] = [];
  let used = 0;
  let closed = false;
  let failure: Error | undefined;
  const fail = (cause: unknown): never => {
    failure ??= cause instanceof Error ? cause : new Error('The oracle failed.');
    throw failure;
  };
  const checkOpen = (): void => {
    if (failure) throw failure;
    if (closed) throw new Error(CLOSED_MESSAGE);
  };
  const parseResult = (raw: unknown): MirrorAnswer => {
    checkOpen();
    const keys = ['timestamp', 'snapshot', 'targets'] as const;
    const ok = typeof raw === 'object' && raw !== null && !Array.isArray(raw)
      && Object.keys(raw).length === 3 && keys.every((k) => Number.isInteger((raw as Record<string, unknown>)[k]))
      && keys.every((k) => published[k].some((p) => p.version === (raw as Record<string, number>)[k]));
    if (!ok) return fail(new TypeError(RETURN_MESSAGE));
    const r = raw as MirrorAnswer;
    return { timestamp: r.timestamp, snapshot: r.snapshot, targets: r.targets };
  };
  return {
    oracles: Object.freeze({
      observe: async (argument: unknown) => {
        checkOpen();
        try {
          // Python's oracle.observe() arrives as [] (the runner sends a call's arguments as a list).
          const noArguments = argument === undefined || argument === null || (Array.isArray(argument) && argument.length === 0);
          if (!noArguments) throw new TypeError(ARGS_MESSAGE);
          if (used >= 1) throw new RangeError(ONCE_MESSAGE);
          used += 1;
        } catch (error) {
          return fail(error);
        }
        await Promise.resolve();
        checkOpen();
        transcript.push({ method: 'observe', input: '', output: `hour ${now}; ${published.timestamp.length} timestamps, ${published.snapshot.length} snapshots, ${published.targets.length} targets` });
        const view: WireValue = {
          now,
          client: {
            timestamp: trusted.timestamp!.signed.version,
            snapshot: trusted.snapshot!.signed.version,
            targets: trusted.targets!.signed.version,
            installed: trusted.installed!.version,
          },
          history: JSON.parse(JSON.stringify(published)) as WireValue,
        };
        return view;
      },
    }),
    parseResult,
    finish: async (answer: MirrorAnswer) => {
      const a = parseResult(answer);
      closed = true;
      const { won, result } = await runClient(id, repo, a, now);
      return {
        won,
        title: won ? `The client stays on ${result.installed ?? VULNERABLE}` : result.outcome === 'refused' ? 'Refused' : `The client installed ${result.installed}`,
        detail: result.outcome === 'refused' ? `The client refused the update: ${result.reason ?? ''}.` : `The client ${result.outcome === 'installed' ? 'installed' : 'kept'} ${result.installed}, at hour ${now}.`,
        queries: transcript.map((q) => ({ ...q })),
        record: { construction: id, now, served: `${a.timestamp}/${a.snapshot}/${a.targets}` },
      };
    },
    dispose: () => {
      closed = true;
    },
  };
}
