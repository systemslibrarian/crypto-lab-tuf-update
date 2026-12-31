/**
 * A TUF client following the specification's "Detailed client workflow":
 * update root, then timestamp, snapshot and targets, then fetch the target.
 * Four groups of checks can be switched off so the exhibits can show what each
 * one stops: signature thresholds, rollback (version) checks, expiry (freeze)
 * checks, and consistency (the hash and version each file must have, as listed
 * by the file above it).
 *
 * A second client, `signedIndexUpdate`, stands for the common design TUF was
 * written against: one signed list of packages, verified with one pinned key.
 */
import { checkThreshold, describe, fileHash, fileLength, type Envelope, type RootSigned, type SnapshotSigned, type TargetsSigned, type TimestampSigned } from './metadata';
import { sha256Hex } from './crypto';
import { TARGET } from './repo';

export interface ClientChecks {
  readonly signatures: boolean;
  readonly rollback: boolean;
  readonly expiry: boolean;
  readonly consistency: boolean;
}
export const ALL_CHECKS: ClientChecks = { signatures: true, rollback: true, expiry: true, consistency: true };

export interface CheckRow { readonly key: string; readonly ok: boolean; readonly enforced: boolean; readonly text: string }

export interface Served {
  readonly roots?: readonly Envelope<RootSigned>[];
  readonly timestamp: Envelope<TimestampSigned>;
  readonly snapshot: Envelope<SnapshotSigned>;
  readonly targets: Envelope<TargetsSigned>;
  /** The target file's bytes as the mirror serves them. */
  readonly file?: string;
}

export interface UpdateResult {
  readonly outcome: 'installed' | 'up-to-date' | 'refused';
  readonly installed?: string;
  readonly rows: readonly CheckRow[];
  readonly reason?: string;
}

export interface Trusted {
  root: Envelope<RootSigned>;
  timestamp?: Envelope<TimestampSigned>;
  snapshot?: Envelope<SnapshotSigned>;
  targets?: Envelope<TargetsSigned>;
  installed?: { version: string; sha256: string };
}

export class TufClient {
  readonly trusted: Trusted;

  constructor(root: Envelope<RootSigned>, readonly checks: ClientChecks = ALL_CHECKS, start?: Partial<Trusted>) {
    this.trusted = { root, ...start };
  }

  async update(served: Served, now: number): Promise<UpdateResult> {
    const rows: CheckRow[] = [];
    const add = (key: string, ok: boolean, enforced: boolean, text: string): boolean => {
      rows.push({ key, ok, enforced, text });
      return enforced && !ok;
    };
    const refuse = (): UpdateResult => ({ outcome: 'refused', rows, reason: rows.find((r) => r.enforced && !r.ok)?.text });
    const c = this.checks;

    // ── Update the root role (one version at a time) ──
    for (const next of served.roots ?? []) {
      const old = this.trusted.root.signed;
      const byOld = await checkThreshold(next, old, 'root');
      const byNew = await checkThreshold(next, next.signed, 'root');
      if (add('root-signatures', byOld.ok && byNew.ok, c.signatures, `root v${next.signed.version}: ${byOld.valid} of ${byOld.threshold} required signatures from the trusted root’s keys, ${byNew.valid} of ${byNew.threshold} from its own`)) return refuse();
      if (add('root-version', next.signed.version === old.version + 1, c.rollback, `root v${next.signed.version} follows trusted root v${old.version}`)) return refuse();
      this.trusted.root = next;
    }
    const root = this.trusted.root.signed;
    if (add('root-expiry', now < root.expires, c.expiry, `trusted root expires at hour ${root.expires}`)) return refuse();

    // ── Timestamp ──
    const ts = served.timestamp;
    const tsSig = await checkThreshold(ts, root, 'timestamp');
    if (add('timestamp-signatures', tsSig.ok, c.signatures, `timestamp v${ts.signed.version}: ${tsSig.valid} of ${tsSig.threshold} signatures valid`)) return refuse();
    const trustedTs = this.trusted.timestamp?.signed;
    if (trustedTs && ts.signed.version === trustedTs.version && c.rollback) {
      // "If the versions are equal, discard the new timestamp and abort the update cycle" — not an error.
      add('timestamp-version', true, true, `timestamp v${ts.signed.version} is the one already trusted: nothing new`);
      if (add('timestamp-expiry', now < trustedTs.expires, c.expiry, `trusted timestamp expires at hour ${trustedTs.expires}`)) return refuse();
      return { outcome: 'up-to-date', installed: this.trusted.installed?.version, rows };
    }
    const tsRollOk = !trustedTs || (ts.signed.version > trustedTs.version && ts.signed.meta['snapshot.json'].version >= trustedTs.meta['snapshot.json'].version);
    if (add('timestamp-version', tsRollOk, c.rollback, trustedTs ? `timestamp v${ts.signed.version} (trusted v${trustedTs.version}) lists snapshot v${ts.signed.meta['snapshot.json'].version} (trusted v${trustedTs.meta['snapshot.json'].version})` : `first timestamp, v${ts.signed.version}`)) return refuse();
    if (add('timestamp-expiry', now < ts.signed.expires, c.expiry, `timestamp expires at hour ${ts.signed.expires}; now hour ${now}`)) return refuse();

    // ── Snapshot ──
    const snap = served.snapshot;
    const listedSnap = ts.signed.meta['snapshot.json'];
    const snapHash = await fileHash(snap);
    if (add('snapshot-hash', snapHash === listedSnap.hashes.sha256 && fileLength(snap) === listedSnap.length, c.consistency, `snapshot file hash ${snapHash.slice(0, 12)}… ${snapHash === listedSnap.hashes.sha256 ? 'matches' : 'differs from'} the hash the timestamp lists`)) return refuse();
    const snapSig = await checkThreshold(snap, root, 'snapshot');
    if (add('snapshot-signatures', snapSig.ok, c.signatures, `snapshot v${snap.signed.version}: ${snapSig.valid} of ${snapSig.threshold} signatures valid`)) return refuse();
    if (add('snapshot-version', snap.signed.version === listedSnap.version, c.consistency, `snapshot v${snap.signed.version}; the timestamp lists v${listedSnap.version}`)) return refuse();
    const trustedSnap = this.trusted.snapshot?.signed;
    const snapRollOk = !trustedSnap || snap.signed.meta['targets.json'].version >= trustedSnap.meta['targets.json'].version;
    if (add('snapshot-rollback', snapRollOk, c.rollback, trustedSnap ? `snapshot lists targets v${snap.signed.meta['targets.json'].version} (trusted lists v${trustedSnap.meta['targets.json'].version})` : 'first snapshot')) return refuse();
    if (add('snapshot-expiry', now < snap.signed.expires, c.expiry, `snapshot expires at hour ${snap.signed.expires}`)) return refuse();

    // ── Targets ──
    const tgt = served.targets;
    const listedTgt = snap.signed.meta['targets.json'];
    const tgtHash = await fileHash(tgt);
    if (add('targets-hash', tgtHash === listedTgt.hashes.sha256, c.consistency, `targets file hash ${tgtHash.slice(0, 12)}… ${tgtHash === listedTgt.hashes.sha256 ? 'matches' : 'differs from'} the hash the snapshot lists`)) return refuse();
    const tgtSig = await checkThreshold(tgt, root, 'targets');
    if (add('targets-signatures', tgtSig.ok, c.signatures, `targets v${tgt.signed.version}: ${tgtSig.valid} of ${tgtSig.threshold} signatures valid`)) return refuse();
    if (add('targets-version', tgt.signed.version === listedTgt.version, c.consistency, `targets v${tgt.signed.version}; the snapshot lists v${listedTgt.version}`)) return refuse();
    if (add('targets-expiry', now < tgt.signed.expires, c.expiry, `targets expires at hour ${tgt.signed.expires}`)) return refuse();

    this.trusted.timestamp = ts;
    this.trusted.snapshot = snap;
    this.trusted.targets = tgt;
    return this.fetchTarget(tgt, served.file, rows);
  }

  private async fetchTarget(tgt: Envelope<TargetsSigned>, file: string | undefined, rows: CheckRow[]): Promise<UpdateResult> {
    const info = tgt.signed.targets[TARGET];
    if (!info) {
      rows.push({ key: 'target-file', ok: false, enforced: true, text: `${TARGET} is not listed` });
      return { outcome: 'refused', rows, reason: rows[rows.length - 1].text };
    }
    if (this.trusted.installed?.sha256 === info.hashes.sha256) return { outcome: 'up-to-date', installed: this.trusted.installed.version, rows };
    const got = file === undefined ? '' : await sha256Hex(file);
    const ok = file !== undefined && got === info.hashes.sha256 && new TextEncoder().encode(file).length === info.length;
    rows.push({ key: 'target-file', ok, enforced: true, text: ok ? `${TARGET} ${info.custom.version}: length and SHA-256 match the targets metadata` : `${TARGET}: the downloaded file does not match the targets metadata` });
    if (!ok) return { outcome: 'refused', rows, reason: rows[rows.length - 1].text };
    this.trusted.installed = { version: info.custom.version, sha256: info.hashes.sha256 };
    return { outcome: 'installed', installed: info.custom.version, rows };
  }
}

/**
 * The design TUF replaced: one signed package list, checked with the key the
 * client ships with, and the version it names installed. No versions, no
 * expiry, no other roles.
 */
export async function signedIndexUpdate(root: RootSigned, served: Served, installed?: string): Promise<UpdateResult> {
  const rows: CheckRow[] = [];
  const sig = await checkThreshold(served.targets, root, 'targets');
  rows.push({ key: 'index-signature', ok: sig.ok, enforced: true, text: `package list signed by the pinned key: ${sig.ok ? 'yes' : 'no'}` });
  if (!sig.ok) return { outcome: 'refused', rows, reason: rows[0].text };
  const info = served.targets.signed.targets[TARGET];
  const ok = info !== undefined && served.file !== undefined && (await sha256Hex(served.file)) === info.hashes.sha256;
  rows.push({ key: 'target-file', ok, enforced: true, text: ok ? `${TARGET} ${info!.custom.version}: SHA-256 matches the signed list` : 'the downloaded file does not match the signed list' });
  if (!ok) return { outcome: 'refused', rows, reason: rows[1].text };
  if (installed === info!.custom.version) return { outcome: 'up-to-date', installed, rows };
  return { outcome: 'installed', installed: info!.custom.version, rows };
}

export { describe };
