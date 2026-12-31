import { createHash, createPublicKey, createVerify } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { canonical } from './canonical';
import { generateKey, sha256Hex, signCanonical, verifyCanonical } from './crypto';
import { checkThreshold, fileBytes, sign } from './metadata';
import { TARGET } from './repo';
import { ALL_CHECKS } from './client';
import { attackMatrix, buildHistory, clientAt, compromiseFor, compromiseMatrix, effective, fastForward, FIXED, freezeWindow, interruptedUpdate, normalUpdate, rotation, setAt, VULNERABLE, type Attack } from './scenarios';

describe('Canonical JSON and ECDSA P-256', () => {
  it('canonical JSON sorts keys, drops whitespace and refuses non-integers', () => {
    expect(canonical({ b: 1, a: [true, null, 'x'], c: { z: 0, y: 'é' } })).toBe('{"a":[true,null,"x"],"b":1,"c":{"y":"é","z":0}}');
    expect(canonical({ '\u00e9': 1, e: 2 })).toBe('{"e":2,"é":1}');
    expect(() => canonical({ x: 1.5 })).toThrow(TypeError);
  });

  it('SHA-256 matches node:crypto, and signatures verify under node:crypto from the raw public key', async () => {
    expect(await sha256Hex('abc')).toBe('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
    const k = await generateKey('t');
    const signed = { _type: 'targets', version: 3, expires: 100 };
    const sig = await signCanonical(signed, k);
    const der = Buffer.concat([Buffer.from('3059301306072a8648ce3d020106082a8648ce3d030107034200', 'hex'), Buffer.from(k.publicKey.keyval.public, 'hex')]);
    const pub = createPublicKey({ key: der, format: 'der', type: 'spki' });
    expect(createVerify('SHA256').update(canonical(signed)).verify({ key: pub, dsaEncoding: 'ieee-p1363' }, Buffer.from(sig, 'hex'))).toBe(true);
    expect(k.keyid).toBe(createHash('sha256').update(canonical(k.publicKey as never)).digest('hex'));
    expect(await verifyCanonical({ ...signed, version: 4 }, sig, k.cryptoPublic)).toBe(false);
  });

  it('thresholds count distinct keys: a repeated signature counts once, and foreign keys not at all', async () => {
    const repo = await buildHistory(0);
    const root = repo.root[0].signed;
    const [r1, r2] = repo.keys.root;
    const once = await sign(root, [r1]);
    expect((await checkThreshold(once, root, 'root')).ok).toBe(false);
    const doubled = { ...once, signatures: [once.signatures[0], once.signatures[0]] };
    expect((await checkThreshold(doubled, root, 'root')).valid).toBe(1);
    expect((await checkThreshold(await sign(root, [r1, r2]), root, 'root')).ok).toBe(true);
    expect((await checkThreshold(await sign(root, [r1, repo.keys.targets[0]]), root, 'root')).valid).toBe(1);
  });
});

describe('The repository and the client', () => {
  it('history: releases at hours 0, 300 and 600, timestamps every 12 hours, snapshots re-signed before expiry', async () => {
    const repo = await buildHistory(612);
    expect(repo.targets.map((t) => t.signed.targets[TARGET].custom.version)).toEqual(['1.4.0', '1.4.1', '1.4.2']);
    expect(repo.timestampIssued.length).toBe(52);
    expect(repo.timestampIssued.every((t, i, a) => i === 0 || t - a[i - 1] === 12)).toBe(true);
    for (const t of [0, 100, 300, 450, 599, 612]) {
      const s = setAt(repo, t);
      expect(t < s.timestamp.signed.expires && t < s.snapshot.signed.expires).toBe(true);
    }
    // Every snapshot lists the hash of the targets file it names, computed here with node:crypto.
    for (const snap of repo.snapshot) {
      const listed = snap.signed.meta['targets.json'];
      expect(createHash('sha256').update(fileBytes(repo.targets[listed.version - 1])).digest('hex')).toBe(listed.hashes.sha256);
    }
  });

  it('an ordinary update installs 1.4.2 after every check passes', async () => {
    const run = await normalUpdate();
    expect(run.before).toBe(VULNERABLE);
    expect(run.result.outcome).toBe('installed');
    expect(run.result.installed).toBe(FIXED);
    expect(run.result.rows.every((r) => r.ok && r.enforced)).toBe(true);
  });

  it('signed is not enough: the signed index is fooled by freeze, rollback and mix-and-match; TUF by none', async () => {
    const rows = await attackMatrix();
    const fooled = (f: (r: (typeof rows)[number]) => boolean) => rows.filter(f).map((r) => r.attack);
    expect(fooled((r) => r.indexFooled)).toEqual(['freeze', 'rollback', 'mix-and-match']);
    expect(fooled((r) => r.tufFooled)).toEqual([]);
    const by = Object.fromEntries(rows.map((r) => [r.attack, r])) as Record<Attack, (typeof rows)[number]>;
    expect(by.honest.tuf.installed).toBe(FIXED);
    expect(by.rollback.index.installed).toBe('1.4.0');
    expect(by.freeze.tuf.reason).toContain('trusted timestamp expires at hour 612');
    expect(by.rollback.tuf.reason).toContain('trusted v');
    expect(by['mix-and-match'].tuf.reason).toContain('differs from the hash the snapshot lists');
    expect(by.arbitrary.tuf.outcome).toBe('refused');
    expect(by.arbitrary.index.outcome).toBe('refused');
  });

  it('each check group stops its own attacks: signatures stop the arbitrary package, expiry stops freeze, consistency stops mix-and-match, rollback and expiry together stop rollback', async () => {
    const fooledWith = async (off: (keyof typeof ALL_CHECKS)[]) => (await attackMatrix({ ...ALL_CHECKS, ...Object.fromEntries(off.map((k) => [k, false])) })).filter((r) => r.tufFooled).map((r) => r.attack);
    expect(await fooledWith(['expiry'])).toEqual(['freeze']);
    expect(await fooledWith(['consistency'])).toEqual(['mix-and-match']);
    expect(await fooledWith(['rollback'])).toEqual([]);
    expect(await fooledWith(['rollback', 'expiry'])).toEqual(['freeze', 'rollback']);
    // The attacker signs a whole consistent set with its own key: only the signature thresholds stop it.
    expect(await fooledWith(['signatures'])).toEqual(['arbitrary']);
  });

  it('key compromise: online keys only freeze, for at most the next expiry they cannot re-sign; malware needs the targets key and the online keys, or two root keys', async () => {
    const rows = Object.fromEntries((await compromiseMatrix()).map((r) => [r.keys, r]));
    expect(Object.entries(rows).filter(([, r]) => r.malware).map(([k]) => k)).toEqual(['targets+snapshot+timestamp', 'root×2']);
    expect(Object.entries(rows).filter(([, r]) => r.rollback).map(([k]) => k)).toEqual(['targets+snapshot+timestamp', 'root×2']);
    // No keys: the trusted timestamp (signed at 696) expires at 720.
    expect(rows.none.freezeHours).toBe(20);
    expect(rows['root×1'].freezeHours).toBe(20);
    expect(rows.targets.freezeHours).toBe(20);
    // The timestamp key: until the current snapshot (signed at hour 600 for 168 hours) expires.
    expect(rows.timestamp.freezeHours).toBe(600 + 168 - 700);
    // Timestamp and snapshot: until the targets metadata expires (signed at 600 for 2160 hours).
    expect(rows['timestamp+snapshot'].freezeHours).toBe(600 + 2160 - 700);
    expect(rows['root×2'].freezeHours).toBe(Infinity);
    expect(rows['root×1'].malwareReason).toContain('1 of 2 required signatures');
  });

  it('any key set: a key is only useful with the keys above it in the chain, and the presets are rows of the same computation', async () => {
    expect(effective({ timestamp: false, snapshot: true, targets: true, root: 0 })).toEqual({ timestamp: false, snapshot: false, targets: false });
    expect(effective({ timestamp: true, snapshot: false, targets: true, root: 1 })).toEqual({ timestamp: true, snapshot: false, targets: false });
    // A stolen snapshot key alone: the timestamp pins the snapshot's hash, so it buys no more than no keys.
    const snapOnly = await compromiseFor({ timestamp: false, snapshot: true, targets: false, root: 0 });
    const none = await compromiseFor({ timestamp: false, snapshot: false, targets: false, root: 0 });
    expect([snapOnly.malware, snapOnly.rollback, snapOnly.freezeHours]).toEqual([none.malware, none.rollback, none.freezeHours]);
    // Targets and timestamp without the snapshot key: still no malware; a freeze until the snapshot expires.
    const tt = await compromiseFor({ timestamp: true, snapshot: false, targets: true, root: 0 });
    expect(tt.malware).toBe(false);
    expect(tt.freezeHours).toBe(600 + 168 - 700);
    // One root key adds nothing to the repository server's keys; two make everything possible.
    const server1 = await compromiseFor({ timestamp: true, snapshot: true, targets: false, root: 1 });
    expect([server1.malware, server1.freezeHours]).toEqual([false, 600 + 2160 - 700]);
    expect((await compromiseFor({ timestamp: false, snapshot: false, targets: true, root: 2 })).malware).toBe(true);
  });

  it('an update cut short (§5.4–5.6): what passed stays trusted, a replay is then a rollback, and a failed download is retried with unchanged metadata', async () => {
    const run = await interruptedUpdate();
    expect(run.corruptSnapshot.result.outcome).toBe('refused');
    expect(run.corruptSnapshot.result.reason).toContain('differs from the hash the timestamp lists');
    // The new timestamp was trusted before the snapshot failed; the snapshot and targets were not.
    expect(run.corruptSnapshot.trusted.timestamp).toBeGreaterThan(50);
    expect(run.corruptSnapshot.trusted.targets).toBe(2);
    // So replaying the hour-595 metadata is now refused as a rollback, not accepted as "nothing new".
    expect(run.replay.result.outcome).toBe('refused');
    expect(run.replay.result.rows.find((r) => r.key === 'timestamp-version')?.ok).toBe(false);
    // Metadata passes, the download is corrupted: refused, metadata kept, 1.4.1 still installed.
    expect(run.corruptFile.result.outcome).toBe('refused');
    expect(run.corruptFile.result.reason).toContain('does not match the targets metadata');
    expect(run.corruptFile.trusted).toMatchObject({ targets: 3, installed: '1.4.1' });
    // The retry: the same timestamp ("nothing new"), and still the right file is fetched and installed.
    expect(run.retry.result.rows.find((r) => r.key === 'timestamp-version')?.text).toContain('nothing new');
    expect(run.retry.result.outcome).toBe('installed');
    expect(run.retry.result.installed).toBe(FIXED);
  });

  it('fast-forward recovery (§5.3.11): after an inflated timestamp, rotating the timestamp key restores updates — only if the client forgets the old timestamp', async () => {
    const spec = await fastForward(true);
    expect(spec.inflated.outcome).not.toBe('refused');
    expect(spec.stuck.outcome).toBe('refused');
    expect(spec.stuck.reason).toContain(`trusted v${spec.inflatedVersion}`);
    expect(spec.afterRotation.rows.find((r) => r.key === 'root-rotation')).toMatchObject({ ok: true, enforced: true });
    expect(spec.afterRotation.outcome).toBe('installed');
    expect(spec.afterRotation.installed).toBe('1.4.3');
    const legacy = await fastForward(false);
    expect(legacy.afterRotation.outcome).toBe('refused');
    expect(legacy.afterRotation.reason).toContain(`trusted v${legacy.inflatedVersion}`);
  });

  it('rotation: root v2, signed by two root keys, retires the stolen targets key; a root signed by one key is refused', async () => {
    const run = await rotation();
    expect(run.beforeRotation.outcome).toBe('installed');
    expect(run.rootUpdate.outcome).toBe('installed');
    expect(run.rootUpdate.installed).toBe('1.4.3');
    expect(run.rootUpdate.rows.find((r) => r.key === 'root-signatures')?.ok).toBe(true);
    expect(run.afterRotation.outcome).toBe('refused');
    expect(run.afterRotation.reason).toContain('targets v');
    expect(run.forgedRoot.outcome).toBe('refused');
    expect(run.forgedRoot.reason).toContain('1 of 2 required signatures');
  });

  it('the freeze window: until the replayed timestamp expires every check passes and the client stays on 1.4.1', async () => {
    const inside = await freezeWindow(605);
    expect(inside.result.outcome).toBe('up-to-date');
    expect(inside.result.installed).toBe(VULNERABLE);
    expect(inside.result.rows.every((r) => r.ok)).toBe(true);
    expect(inside.replayedExpires).toBe(612);
    const after = await freezeWindow(612);
    expect(after.result.outcome).toBe('refused');
  });

  it('a client never trusts a file that is not the one the metadata names', async () => {
    const repo = await buildHistory(612);
    const client = await clientAt(repo, 595);
    const latest = repo.latest();
    const r = await client.update({ ...latest, file: 'photo-app 1.4.2\n ' }, 610);
    expect(r.outcome).toBe('refused');
    expect(r.reason).toContain('does not match the targets metadata');
    // Same length, different bytes: only the hash can tell.
    const same = await (await clientAt(repo, 595)).update({ ...latest, file: 'photo-app 1.4.9\n' }, 610);
    expect(same.outcome).toBe('refused');
  });
});
