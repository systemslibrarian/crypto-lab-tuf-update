/**
 * A TUF repository on the lab's clock (hours). Root and targets keys are
 * offline (root: 2 of 3); snapshot and timestamp keys are online. Every
 * release signs new targets, snapshot and timestamp metadata; the timestamp is
 * re-signed every 12 hours, and the snapshot whenever it is within two days of
 * expiring. Every version ever published stays in the history,
 * which is what an attacker who controls a mirror can replay.
 */
import { generateKey, sha256Hex, type KeyPair } from './crypto';
import { describe, sign, type Envelope, type Role, type RootSigned, type SnapshotSigned, type TargetsSigned, type TimestampSigned } from './metadata';

export const LIFETIME: Readonly<Record<Role, number>> = { root: 8760, targets: 2160, snapshot: 168, timestamp: 24 };
export const TIMESTAMP_EVERY = 12;
export const TARGET = 'photo-app.tar';

export interface RepoKeys {
  readonly root: readonly KeyPair[];
  readonly targets: readonly KeyPair[];
  readonly snapshot: readonly KeyPair[];
  readonly timestamp: readonly KeyPair[];
}

let cached: Promise<RepoKeys> | undefined;
/** One set of key pairs per page (generation is the slow part). Each game and exhibit builds its own history. */
export function repoKeys(): Promise<RepoKeys> {
  cached ??= (async () => ({
    root: [await generateKey('root-1'), await generateKey('root-2'), await generateKey('root-3')],
    targets: [await generateKey('targets')],
    snapshot: [await generateKey('snapshot')],
    timestamp: [await generateKey('timestamp')],
  }))();
  return cached;
}

/** The content of a release: what the target file holds. */
export const releaseBytes = (appVersion: string): string => `photo-app ${appVersion}\n`;

export class Repository {
  readonly root: Envelope<RootSigned>[] = [];
  readonly targets: Envelope<TargetsSigned>[] = [];
  readonly snapshot: Envelope<SnapshotSigned>[] = [];
  readonly timestamp: Envelope<TimestampSigned>[] = [];
  /** Issue hour of each timestamp version, for display and for the Challenge. */
  readonly timestampIssued: number[] = [];
  readonly files = new Map<string, string>();
  keys: RepoKeys;

  private constructor(keys: RepoKeys) {
    this.keys = keys;
  }

  static async create(now: number, keys?: RepoKeys): Promise<Repository> {
    const repo = new Repository(keys ?? (await repoKeys()));
    await repo.signRoot(now, repo.keys.root);
    return repo;
  }

  rootSigned(version: number, now: number, keys: RepoKeys = this.keys): RootSigned {
    const all = [...keys.root, ...keys.targets, ...keys.snapshot, ...keys.timestamp];
    return {
      _type: 'root', spec_version: '1.0.0', version, expires: now + LIFETIME.root, consistent_snapshot: false,
      keys: Object.fromEntries(all.map((k) => [k.keyid, k.publicKey])),
      roles: {
        root: { keyids: keys.root.map((k) => k.keyid), threshold: 2 },
        targets: { keyids: keys.targets.map((k) => k.keyid), threshold: 1 },
        snapshot: { keyids: keys.snapshot.map((k) => k.keyid), threshold: 1 },
        timestamp: { keyids: keys.timestamp.map((k) => k.keyid), threshold: 1 },
      },
    };
  }

  /** Sign root version n+1 with the given root keys (a rotation is signed by old and new root keys). */
  async signRoot(now: number, signers: readonly KeyPair[], keys: RepoKeys = this.keys): Promise<Envelope<RootSigned>> {
    const env = await sign(this.rootSigned(this.root.length + 1, now, keys), signers);
    this.root.push(env);
    this.keys = keys;
    return env;
  }

  async release(appVersion: string, now: number): Promise<void> {
    const content = releaseBytes(appVersion);
    this.files.set(`${TARGET}@${appVersion}`, content);
    const targets = await sign<TargetsSigned>({
      _type: 'targets', spec_version: '1.0.0', version: this.targets.length + 1, expires: now + LIFETIME.targets,
      targets: { [TARGET]: { length: new TextEncoder().encode(content).length, hashes: { sha256: await sha256Hex(content) }, custom: { version: appVersion } } },
    }, this.keys.targets);
    this.targets.push(targets);
    const snapshot = await sign<SnapshotSigned>({ _type: 'snapshot', spec_version: '1.0.0', version: this.snapshot.length + 1, expires: now + LIFETIME.snapshot, meta: { 'targets.json': await describe(targets) } }, this.keys.snapshot);
    this.snapshot.push(snapshot);
    await this.refreshTimestamp(now);
  }

  /** The regular online re-signing: a new snapshot when the current one is within two days of expiry, then a new timestamp. */
  async refresh(now: number): Promise<void> {
    const current = this.snapshot[this.snapshot.length - 1];
    if (current.signed.expires - now < 48) {
      const targets = this.targets[this.targets.length - 1];
      this.snapshot.push(await sign<SnapshotSigned>({ ...current.signed, version: current.signed.version + 1, expires: now + LIFETIME.snapshot, meta: { 'targets.json': await describe(targets) } }, this.keys.snapshot));
    }
    await this.refreshTimestamp(now);
  }

  async refreshTimestamp(now: number): Promise<Envelope<TimestampSigned>> {
    const snapshot = this.snapshot[this.snapshot.length - 1];
    const ts = await sign<TimestampSigned>({ _type: 'timestamp', spec_version: '1.0.0', version: this.timestamp.length + 1, expires: now + LIFETIME.timestamp, meta: { 'snapshot.json': await describe(snapshot) } }, this.keys.timestamp);
    this.timestamp.push(ts);
    this.timestampIssued.push(now);
    return ts;
  }

  /** The current published set, as an honest mirror serves it. */
  latest(): { timestamp: Envelope<TimestampSigned>; snapshot: Envelope<SnapshotSigned>; targets: Envelope<TargetsSigned> } {
    return { timestamp: this.timestamp[this.timestamp.length - 1], snapshot: this.snapshot[this.snapshot.length - 1], targets: this.targets[this.targets.length - 1] };
  }

  /** The target file a targets version names, from the repository's storage. */
  fileFor(targets: Envelope<TargetsSigned>): string | undefined {
    const t = targets.signed.targets[TARGET];
    return t ? this.files.get(`${TARGET}@${t.custom.version}`) : undefined;
  }
}
