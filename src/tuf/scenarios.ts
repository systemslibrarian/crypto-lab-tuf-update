/**
 * The exhibits' runs, on one timeline (hours): photo-app 1.4.0 at hour 0,
 * 1.4.1 at hour 300, and 1.4.2 — which fixes a hole in 1.4.1 — at hour 600.
 * The timestamp is re-signed every 12 hours. Outcomes are computed by running
 * the clients in client.ts on the metadata the repository and the attacker sign.
 */
import { generateKey, type KeyPair } from './crypto';
import { describe, sign, type Envelope, type RootSigned, type SnapshotSigned, type TargetsSigned, type TimestampSigned } from './metadata';
import { LIFETIME, Repository, TARGET, TIMESTAMP_EVERY, releaseBytes, repoKeys, type RepoKeys } from './repo';
import { ALL_CHECKS, TufClient, signedIndexUpdate, type ClientChecks, type Served, type UpdateResult } from './client';
import { sha256Hex } from './crypto';

export const RELEASES: readonly (readonly [number, string])[] = [[0, '1.4.0'], [300, '1.4.1'], [600, '1.4.2']];
export const FIXED = '1.4.2';
export const VULNERABLE = '1.4.1';

/** Build the repository's history up to `until`, releases and timestamp refreshes in order. */
export async function buildHistory(until: number, releases = RELEASES, keys?: RepoKeys): Promise<Repository> {
  const repo = await Repository.create(0, keys);
  let r = 0;
  for (let t = 0; t <= until; t += TIMESTAMP_EVERY) {
    if (r < releases.length && releases[r][0] === t) await repo.release(releases[r++][1], t);
    else if (repo.targets.length > 0) await repo.refresh(t);
  }
  return repo;
}

/** The consistent set the repository had published at hour `at` (what an honest mirror served then). */
export function setAt(repo: Repository, at: number): Served {
  let i = -1;
  repo.timestampIssued.forEach((t, k) => {
    if (t <= at) i = k;
  });
  const timestamp = repo.timestamp[i];
  const snapshot = repo.snapshot[timestamp.signed.meta['snapshot.json'].version - 1];
  const targets = repo.targets[snapshot.signed.meta['targets.json'].version - 1];
  return { timestamp, snapshot, targets, file: repo.fileFor(targets) };
}

/** A client that last updated honestly at hour `at`. */
export async function clientAt(repo: Repository, at: number, checks: ClientChecks = ALL_CHECKS): Promise<TufClient> {
  const client = new TufClient(repo.root[0], ALL_CHECKS);
  await client.update(setAt(repo, at), at);
  return new TufClient(repo.root[0], checks, { ...client.trusted });
}

// ── 01 An ordinary update ────────────────────────────────────────────────────

export interface NormalRun { readonly served: Served; readonly root: Envelope<RootSigned>; readonly result: UpdateResult; readonly before: string | undefined }

export async function normalUpdate(): Promise<NormalRun> {
  const repo = await buildHistory(612);
  const client = await clientAt(repo, 595);
  const before = client.trusted.installed?.version;
  const served = repo.latest();
  const result = await client.update({ ...served, file: repo.fileFor(served.targets) }, 610);
  return { served: { ...served, file: repo.fileFor(served.targets) }, root: repo.root[0], result, before };
}

// ── 02 Signed is not enough ──────────────────────────────────────────────────

export const ATTACKS = ['honest', 'freeze', 'rollback', 'mix-and-match', 'arbitrary'] as const;
export type Attack = (typeof ATTACKS)[number];
export const ATTACK_LABELS: Readonly<Record<Attack, string>> = {
  honest: 'Honest mirror: the current metadata (control)',
  freeze: 'Freeze: replay the metadata the client already has',
  rollback: 'Rollback: replay the set from hour 200, naming 1.4.0',
  'mix-and-match': 'Mix-and-match: today’s timestamp and snapshot, the first targets file',
  arbitrary: 'Arbitrary package: a backdoor, with every file signed by the attacker’s own key',
};
export const ATTACK_NOW = 700;
export const CLIENT_LAST_UPDATE = 595;

export interface AttackRow { readonly attack: Attack; readonly index: UpdateResult; readonly tuf: UpdateResult; readonly indexFooled: boolean; readonly tufFooled: boolean }

/** Fooled: the client ends without the fix and does not report a problem. */
const fooled = (r: UpdateResult): boolean => r.outcome !== 'refused' && r.installed !== FIXED;

let attackerKey: Promise<KeyPair> | undefined;
const mallory = (): Promise<KeyPair> => (attackerKey ??= generateKey('attacker'));

export async function servedFor(repo: Repository, attack: Attack): Promise<Served> {
  const latest = repo.latest();
  switch (attack) {
    case 'honest':
      return { ...latest, file: repo.fileFor(latest.targets) };
    case 'freeze':
      return setAt(repo, CLIENT_LAST_UPDATE);
    case 'rollback':
      return setAt(repo, 200);
    case 'mix-and-match':
      return { timestamp: latest.timestamp, snapshot: latest.snapshot, targets: repo.targets[0], file: repo.fileFor(repo.targets[0]) };
    case 'arbitrary': {
      // The attacker's own key signs a whole consistent set: new versions, fresh expiry, a backdoor.
      const malware = 'photo-app 1.4.2 (with a backdoor)\n';
      const k = [await mallory()];
      const targets = await sign<TargetsSigned>({ ...latest.targets.signed, version: latest.targets.signed.version + 1, expires: ATTACK_NOW + LIFETIME.targets, targets: { [TARGET]: { length: new TextEncoder().encode(malware).length, hashes: { sha256: await sha256Hex(malware) }, custom: { version: '1.4.2' } } } }, k);
      const snapshot = await sign<SnapshotSigned>({ ...latest.snapshot.signed, version: latest.snapshot.signed.version + 1, expires: ATTACK_NOW + LIFETIME.snapshot, meta: { 'targets.json': await describe(targets) } }, k);
      const timestamp = await sign<TimestampSigned>({ ...latest.timestamp.signed, version: latest.timestamp.signed.version + 1, expires: ATTACK_NOW + LIFETIME.timestamp, meta: { 'snapshot.json': await describe(snapshot) } }, k);
      return { timestamp, snapshot, targets, file: malware };
    }
  }
}

export async function attackMatrix(checks: ClientChecks = ALL_CHECKS): Promise<AttackRow[]> {
  const repo = await buildHistory(ATTACK_NOW);
  const rows: AttackRow[] = [];
  for (const attack of ATTACKS) {
    const served = await servedFor(repo, attack);
    const index = await signedIndexUpdate(repo.root[0].signed, served, VULNERABLE);
    const client = await clientAt(repo, CLIENT_LAST_UPDATE, checks);
    const tuf = await client.update(served, ATTACK_NOW);
    // A backdoored file counts as fooled even though it is labelled 1.4.2.
    const backdoor = (r: UpdateResult): boolean => attack === 'arbitrary' && r.outcome === 'installed';
    rows.push({ attack, index, tuf, indexFooled: fooled(index) || backdoor(index), tufFooled: fooled(tuf) || backdoor(tuf) });
  }
  return rows;
}

// ── 03 Key compromise ────────────────────────────────────────────────────────

export const KEY_SETS = ['none', 'timestamp', 'timestamp+snapshot', 'targets', 'targets+snapshot+timestamp', 'root×1', 'root×2'] as const;
export type KeySet = (typeof KEY_SETS)[number];
export const KEY_SET_LABELS: Readonly<Record<KeySet, string>> = {
  none: 'No keys (a malicious mirror)',
  timestamp: 'The timestamp key (online)',
  'timestamp+snapshot': 'Timestamp and snapshot keys (the repository server)',
  targets: 'The targets key alone (offline)',
  'targets+snapshot+timestamp': 'The repository server and the targets key',
  'root×1': 'One of the three root keys',
  'root×2': 'Two of the three root keys',
};

export interface CompromiseRow {
  readonly keys: KeySet;
  /** The client installs a backdoored photo-app. */
  readonly malware: boolean;
  /** The client installs 1.4.1 again. */
  readonly rollback: boolean;
  /** How long, in hours from now, the attacker can hold the client on old content while every check passes (confirmed by running the client at the bound); Infinity with full control. */
  readonly freezeHours: number;
  readonly malwareReason?: string;
}

const COMPROMISE_NOW = 700;

/**
 * The attacker re-signs whatever its stolen keys allow and replays the rest. For root keys it
 * first tries to publish root v2 naming its own keys for every role.
 */
async function attempt(repo: Repository, stolen: KeySet, content: { appVersion: string; bytes: string } | null, now: number): Promise<UpdateResult> {
  const k = repo.keys;
  const mine = await mallory();
  const has = (role: 'timestamp' | 'snapshot' | 'targets'): boolean => stolen.includes(role) || stolen === 'root×2';
  const keyFor = (role: 'timestamp' | 'snapshot' | 'targets'): KeyPair[] => (stolen === 'root×2' ? [mine] : [...k[role]]);
  const roots: Envelope<RootSigned>[] = [];
  // A forged root is worth sending to install content; for a freeze, a root that fails its threshold would only end it.
  if (stolen.startsWith('root') && (content !== null || stolen === 'root×2')) {
    const attackerKeys: RepoKeys = { root: k.root, targets: [mine], snapshot: [mine], timestamp: [mine] };
    const signers = stolen === 'root×2' ? k.root.slice(0, 2) : k.root.slice(0, 1);
    roots.push(await sign(repo.rootSigned(2, now, attackerKeys), signers));
  }
  const latest = repo.latest();
  let targets = latest.targets;
  let file = repo.fileFor(targets);
  if (has('targets')) {
    // Re-sign targets: with new content, or the same content with a fresh version and expiry (to freeze).
    const entries = content
      ? { [TARGET]: { length: new TextEncoder().encode(content.bytes).length, hashes: { sha256: await sha256Hex(content.bytes) }, custom: { version: content.appVersion } } }
      : latest.targets.signed.targets;
    targets = await sign<TargetsSigned>({ ...latest.targets.signed, version: latest.targets.signed.version + 1, expires: now + LIFETIME.targets, targets: entries }, keyFor('targets'));
    if (content) file = content.bytes;
  } else if (content) {
    file = content.bytes; // without the targets key, a mirror can only swap the file itself
  }
  let snapshot = latest.snapshot;
  if (has('snapshot')) snapshot = await sign<SnapshotSigned>({ ...latest.snapshot.signed, version: latest.snapshot.signed.version + 1, expires: now + LIFETIME.snapshot, meta: { 'targets.json': await describe(targets) } }, keyFor('snapshot'));
  let timestamp = latest.timestamp;
  if (has('timestamp')) timestamp = await sign<TimestampSigned>({ ...latest.timestamp.signed, version: latest.timestamp.signed.version + 1, expires: now + LIFETIME.timestamp, meta: { 'snapshot.json': await describe(snapshot) } }, keyFor('timestamp'));
  const client = await clientAt(repo, COMPROMISE_NOW - 4);
  return client.update({ roots, timestamp, snapshot, targets, file }, now);
}

/** The first expiry among the files the attacker cannot re-sign; null when it can re-sign all of them, root included. */
function freezeBound(repo: Repository, keys: KeySet): number | null {
  if (keys === 'root×2') return null;
  const latest = repo.latest();
  const can = (role: string): boolean => keys.includes(role);
  const expiries = [repo.root[repo.root.length - 1].signed.expires];
  if (!can('timestamp')) expiries.push(latest.timestamp.signed.expires);
  if (!can('snapshot')) expiries.push(latest.snapshot.signed.expires);
  if (!can('targets')) expiries.push(latest.targets.signed.expires);
  return Math.min(...expiries);
}

export async function compromiseMatrix(): Promise<CompromiseRow[]> {
  const repo = await buildHistory(COMPROMISE_NOW - 4);
  const rows: CompromiseRow[] = [];
  for (const keys of KEY_SETS) {
    const m = await attempt(repo, keys, { appVersion: '1.4.2', bytes: 'photo-app 1.4.2 (with a backdoor)\n' }, COMPROMISE_NOW);
    const r = await attempt(repo, keys, { appVersion: VULNERABLE, bytes: releaseBytes(VULNERABLE) }, COMPROMISE_NOW);
    // Freeze: the attacker serves no new content and re-signs what its keys allow. The client's
    // checks stop it at the first expiry among the files it cannot re-sign; run the client just
    // before and at that hour to confirm the bound.
    const bound = freezeBound(repo, keys);
    let freezeHours = 0;
    if (bound !== null) {
      const before = await attempt(repo, keys, null, bound - 1);
      const at = await attempt(repo, keys, null, bound);
      if (before.outcome !== 'refused' && at.outcome === 'refused') freezeHours = bound - COMPROMISE_NOW;
      else throw new Error(`freeze bound for ${keys} not confirmed`);
    }
    rows.push({ keys, malware: m.outcome === 'installed', rollback: r.outcome === 'installed' && r.installed === VULNERABLE, freezeHours: bound === null ? Infinity : freezeHours, malwareReason: m.reason });
  }
  return rows;
}

// ── 04 Rotating keys through root ────────────────────────────────────────────

export interface RotationRun {
  readonly beforeRotation: UpdateResult;
  readonly rootUpdate: UpdateResult;
  readonly afterRotation: UpdateResult;
  readonly forgedRoot: UpdateResult;
  readonly newRoot: Envelope<RootSigned>;
}

/**
 * The targets key is stolen. Before the repository reacts, the attacker's backdoored release
 * (with the repository server's online keys) installs. Then root v2 — signed by two root keys —
 * names a new targets key, and 1.4.3 is released under it; once the client has root v2, the stolen
 * key's signatures count for nothing.
 * A forged root v2 signed by one stolen root key is refused.
 */
export async function rotation(): Promise<RotationRun> {
  const base = await repoKeys();
  const repo = await buildHistory(COMPROMISE_NOW - 4, RELEASES, base);
  const stolen = base.targets[0];
  const backdoor = 'photo-app 1.4.2 (with a backdoor)\n';
  const forge = async (r: Repository): Promise<Served> => {
    const latest = r.latest();
    const targets = await sign<TargetsSigned>({ ...latest.targets.signed, version: latest.targets.signed.version + 1, targets: { [TARGET]: { length: new TextEncoder().encode(backdoor).length, hashes: { sha256: await sha256Hex(backdoor) }, custom: { version: '1.4.2' } } } }, [stolen]);
    const snapshot = await sign<SnapshotSigned>({ ...latest.snapshot.signed, version: latest.snapshot.signed.version + 1, meta: { 'targets.json': await describe(targets) } }, r.keys.snapshot);
    const timestamp = await sign<TimestampSigned>({ ...latest.timestamp.signed, version: latest.timestamp.signed.version + 1, meta: { 'snapshot.json': await describe(snapshot) } }, r.keys.timestamp);
    return { timestamp, snapshot, targets, file: backdoor };
  };
  const beforeRotation = await (await clientAt(repo, COMPROMISE_NOW - 4)).update(await forge(repo), COMPROMISE_NOW);

  const newTargets = await generateKey('targets-2');
  const rotated: RepoKeys = { ...base, targets: [newTargets] };
  const newRoot = await repo.signRoot(COMPROMISE_NOW, base.root.slice(0, 2), rotated);
  await repo.release('1.4.3', COMPROMISE_NOW);
  const client = await clientAt(repo, COMPROMISE_NOW - 4);
  const rootUpdate = await client.update({ roots: [newRoot], ...repo.latest(), file: repo.fileFor(repo.latest().targets) }, COMPROMISE_NOW + 1);
  const afterRotation = await client.update(await forge(repo), COMPROMISE_NOW + 2);

  const mine = await mallory();
  const forged = await sign(repo.rootSigned(3, COMPROMISE_NOW, { ...rotated, targets: [mine] }), base.root.slice(2, 3));
  const forgedRoot = await client.update({ roots: [forged], ...repo.latest(), file: repo.fileFor(repo.latest().targets) }, COMPROMISE_NOW + 3);
  return { beforeRotation, rootUpdate, afterRotation, forgedRoot, newRoot };
}

// ── 05 The freeze window ─────────────────────────────────────────────────────

export interface FreezeRun { readonly result: UpdateResult; readonly replayedExpires: number; readonly fixPublishedAt: number; readonly now: number }

/**
 * The client last updated at hour 595, trusting the timestamp signed at hour 588 (expires 612).
 * 1.4.2 is published at hour 600. A mirror keeps serving the client the set it already has.
 */
export async function freezeWindow(now: number): Promise<FreezeRun> {
  const repo = await buildHistory(Math.max(now, 612));
  const client = await clientAt(repo, CLIENT_LAST_UPDATE);
  const replay = setAt(repo, CLIENT_LAST_UPDATE);
  const result = await client.update(replay, now);
  return { result, replayedExpires: replay.timestamp.signed.expires, fixPublishedAt: 600, now };
}
