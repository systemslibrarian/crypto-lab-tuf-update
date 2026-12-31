#!/usr/bin/env node
/*
 * Mutation runner (§4.1c). Every mutation is a CONCRETE PATCH — file, an anchor
 * that must occur exactly once, its replacement — never a sentence. A KILL is
 * defined by four rules, all enforced here:
 *   1. the owning test PASSED unmutated, in this same run;
 *   2. the patch actually CHANGED the file (anchor found exactly once);
 *   3. the run served the MUTATED code — the built bundle's hash moved;
 *   4. a patch that does not compile is DOES NOT BUILD, never a kill.
 * A red run whose output is a build error, a server that never started or a
 * refused connection is classified, not counted. Playwright runs with CI=1 so
 * `reuseExistingServer` is off and no stale server can answer.
 *
 * The records in mutations/observed.json are written by this script from what
 * it ran. Nothing in that file is typed by hand.
 *
 * Usage: node scripts/mutate.mjs            all mutations
 *        node scripts/mutate.mjs M03 M07    selected ids
 */
import { execSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync, readdirSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { stripVTControlCharacters } from 'node:util';

// Both runners treat the name as a REGULAR EXPRESSION. An unescaped "[00]" in a
// test name once matched nothing, ran zero tests and passed — the §4.1e hazard —
// so names are escaped here AND every owner run must report a nonzero count.
const re = (name) => name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const UNIT = (name) => `npx vitest run -t ${JSON.stringify(re(name))}`;
// --retries=0: a retry that passes on a lucky draw would read as a survivor.
const CLAIM = (name) => `npx playwright test --project=claims --retries=0 -g ${JSON.stringify(re(name))}`;
const A11Y = `npx playwright test --project=a11y --retries=0 -g "dark theme$"`;

export const MUTATIONS = [
  {
    id: 'M01', what: 'thresholds count signatures from keys the role does not list',
    file: 'src/tuf/metadata.ts',
    anchor: '    if (seen.has(s.keyid) || !keyids.includes(s.keyid)) continue;',
    replace: '    if (seen.has(s.keyid) || (!keyids.includes(s.keyid) && false)) continue;',
    owner: UNIT('thresholds count distinct keys'),
  },
  {
    id: 'M02', what: 'an unchanged timestamp is trusted for ever: its expiry is not checked (shown on the page)',
    file: 'src/tuf/client.ts',
    anchor: "      if (add('timestamp-expiry', now < trustedTs.expires, c.expiry,",
    replace: "      if (add('timestamp-expiry', true, c.expiry,",
    owner: CLAIM('the negative claim: every check passes at hour 605, and the client still runs 1.4.1'),
  },
  {
    id: 'M03', what: 'no rollback checks: older timestamps and snapshots are accepted',
    file: 'src/tuf/client.ts',
    anchor: '    const tsRollOk = !trustedTs || (',
    replace: '    const tsRollOk = !trustedTs || ts.signed.version >= 0 || (',
    prelude: { anchor: '    const snapRollOk = !trustedSnap || ', replace: '    const snapRollOk = !trustedSnap || snap.signed.version >= 0 || ' },
    owner: UNIT('each check group stops its own attacks'),
  },
  {
    id: 'M04', what: 'no consistency check on targets: a targets file from another day is accepted (shown on the page)',
    file: 'src/tuf/client.ts',
    anchor: "    if (add('targets-version', tgt.signed.version === listedTgt.version, c.consistency,",
    replace: "    if (add('targets-version', true, c.consistency,",
    prelude: { anchor: 'tgtHash === listedTgt.hashes.sha256,', replace: 'true,' },
    owner: CLAIM('a keyless mirror fools the signed list and never the TUF client'),
  },
  {
    id: 'M05', what: 'every threshold is one: a single stolen root key signs a new root',
    file: 'src/tuf/metadata.ts',
    anchor: 'ok: seen.size >= threshold,',
    replace: 'ok: seen.size >= 1,',
    owner: UNIT('key compromise'),
  },
  {
    id: 'M06', what: 'trusted targets metadata never expires',
    file: 'src/tuf/client.ts',
    anchor: "      if (add('targets-expiry', now < keptTgt.signed.expires, c.expiry,",
    replace: "      if (add('targets-expiry', true, c.expiry,",
    owner: UNIT('key compromise'),
  },
  {
    id: 'M07', what: 'the downloaded file is not compared with the targets hash',
    file: 'src/tuf/client.ts',
    anchor: '    const ok = file !== undefined && got === info.hashes.sha256 && ',
    replace: '    const ok = file !== undefined && got.length > 0 && ',
    owner: UNIT('a client never trusts a file that is not the one the metadata names'),
  },
  {
    id: 'M08', what: 'the signed-list client installs an unsigned list (shown on the page)',
    file: 'src/tuf/client.ts',
    anchor: "  if (!sig.ok) return { outcome: 'refused', rows, reason: rows[0].text };",
    replace: "  if (!sig.ok && false) return { outcome: 'refused', rows, reason: rows[0].text };",
    owner: CLAIM('a keyless mirror fools the signed list and never the TUF client'),
  },
  {
    id: 'M09', what: 'the chain shows a hash that is not the one the timestamp lists',
    file: 'src/ui/rolesPanel.ts',
    anchor: "ts.meta['snapshot.json'].hashes.sha256.slice(0, 16)",
    replace: "ts.meta['snapshot.json'].hashes.sha256.slice(1, 17)",
    owner: CLAIM('the ordinary update: every hash in the chain recomputed'),
  },
  {
    id: 'M10', what: 'negative-claim statement removed from the fixture (§4.1d bite, assertion 3)',
    file: 'src/ui/freezePanel.ts',
    anchor: "        frozen ? h('div', { class: 'negative-claim', 'data-claim': 'negative' }, h('p', { class: 'negative-claim-title' }, 'What TUF does NOT guarantee'), h('p', {}, NEGATIVE_CLAIM)) : '',\n",
    replace: '',
    owner: CLAIM('the negative claim: every check passes at hour 605'),
  },
  {
    id: 'M11', what: 'a check inside the fixture not enforced: the unchanged-timestamp check (§4.1d bite, assertion 2)',
    file: 'src/tuf/client.ts',
    anchor: "      add('timestamp-version', true, true, ",
    replace: "      add('timestamp-version', true, false, ",
    owner: CLAIM('the negative claim: every check passes at hour 605'),
  },
  {
    id: 'M13', what: 'no fast-forward recovery: rotated timestamp keys leave the inflated timestamp trusted',
    file: 'src/tuf/client.ts',
    anchor: '          delete this.trusted.timestamp;\n          delete this.trusted.snapshot;\n',
    replace: '',
    owner: UNIT('fast-forward recovery'),
  },
  {
    id: 'M14', what: 'a verified timestamp is trusted only when the whole update succeeds',
    file: 'src/tuf/client.ts',
    anchor: '      this.trusted.timestamp = ts;\n',
    replace: '',
    prelude: { anchor: '    return this.fetchTarget(this.trusted.targets!, served.file, rows);', replace: '    this.trusted.timestamp = ts;\n    return this.fetchTarget(this.trusted.targets!, served.file, rows);' },
    owner: UNIT('an update cut short'),
  },
  {
    id: 'M15', what: 'an unchanged timestamp ends the cycle: a failed download is never retried',
    file: 'src/tuf/client.ts',
    anchor: "      if (add('timestamp-expiry', now < trustedTs.expires, c.expiry, `trusted timestamp expires at hour ${trustedTs.expires}`)) return refuse();\n",
    replace: "      if (add('timestamp-expiry', now < trustedTs.expires, c.expiry, `trusted timestamp expires at hour ${trustedTs.expires}`)) return refuse();\n      return { outcome: 'up-to-date', installed: this.trusted.installed?.version, rows };\n",
    owner: UNIT('an update cut short'),
  },
  {
    id: 'M16', what: 'the interactive matrix counts the snapshot key without the timestamp key (shown on the page)',
    file: 'src/tuf/scenarios.ts',
    anchor: '  const snapshot = st.snapshot && timestamp;',
    replace: '  const snapshot = st.snapshot;',
    owner: UNIT('any key set'),
  },
  {
    id: 'M12', what: 'gate bite: muted text token darkened below 4.5:1',
    file: 'src/style.css',
    anchor: '--text-dim: #b3bdc8;',
    replace: '--text-dim: #4a525c;',
    owner: A11Y,
  },
];

// Vitest colours its summary even through a pipe, and the colour codes sit between
// "Tests" and the count. Strip them here, before anything parses the output.
const sh = (cmd) => {
  try {
    return { ok: true, out: stripVTControlCharacters(execSync(cmd, { encoding: 'utf8', stdio: 'pipe', env: { ...process.env, CI: '1' }, maxBuffer: 64 << 20 })) };
  } catch (e) {
    return { ok: false, out: stripVTControlCharacters(`${e.stdout ?? ''}${e.stderr ?? ''}`) };
  }
};
const bundleHash = () => {
  const dir = join('dist', 'assets');
  const h = createHash('md5');
  for (const f of readdirSync(dir).sort()) h.update(f).update(readFileSync(join(dir, f)));
  return h.digest('hex');
};
/** Tests actually executed, from the runner's own summary line; 0 means the run proved nothing. */
const testsRan = (out) => {
  const v = /Tests\s+(?:\d+ failed \| )?(\d+) passed/.exec(out) ?? /Tests\s+(\d+) failed/.exec(out);
  const p = /(\d+) passed \(/.exec(out) ?? /(\d+) failed/.exec(out);
  return Number((v ?? p)?.[1] ?? 0);
};
const INFRA = /webServer|ECONNREFUSED|was not able to start|Error: Cannot find module|error TS\d+/;

const wanted = process.argv.slice(2);
const list = wanted.length ? MUTATIONS.filter((m) => wanted.includes(m.id)) : MUTATIONS;

const build0 = sh('npm run build');
if (!build0.ok) throw new Error('baseline build fails; refusing to mutate');
const baseHash = bundleHash();
const ownerBaseline = new Map();
for (const owner of new Set(list.map((m) => m.owner))) {
  const r = sh(owner);
  const n = testsRan(r.out);
  ownerBaseline.set(owner, r.ok && n > 0);
  console.log(`baseline ${r.ok ? 'PASS' : 'FAIL'} (${n} test${n === 1 ? '' : 's'})  ${owner}`);
}

const records = [];
for (const m of list) {
  const src = readFileSync(m.file, 'utf8');
  const count = src.split(m.anchor).length - 1;
  const rec = { id: m.id, what: m.what, file: m.file, owner: m.owner, ownerPassedUnmutated: ownerBaseline.get(m.owner) };
  if (count !== 1) {
    records.push({ ...rec, result: `ANCHOR FOUND ${count} TIMES` });
    console.log(`${m.id} ANCHOR FOUND ${count} TIMES`);
    continue;
  }
  let mutated = src.replace(m.anchor, m.replace);
  if (m.prelude) mutated = mutated.replace(m.prelude.anchor, m.prelude.replace);
  writeFileSync(m.file, mutated);
  try {
    const b = sh('npm run build');
    if (!b.ok) {
      records.push({ ...rec, result: 'DOES NOT BUILD' });
      console.log(`${m.id} DOES NOT BUILD`);
      continue;
    }
    const h = bundleHash();
    const t = sh(m.owner);
    const infra = !t.ok && INFRA.test(t.out);
    const killed = rec.ownerPassedUnmutated && h !== baseHash && !t.ok && !infra;
    const result = killed ? 'KILLED' : infra ? 'INCONCLUSIVE (infrastructure failure)' : h === baseHash ? 'INCONCLUSIVE (bundle unchanged)' : 'SURVIVED';
    const failLine = t.out.split('\n').find((l) => /✘|FAIL|AssertionError|Expected|expect\(/.test(l)) ?? '';
    records.push({ ...rec, bundleHashChanged: h !== baseHash, ownerFailedMutated: !t.ok, result, evidence: failLine.trim().slice(0, 240) });
    console.log(`${m.id} ${result}  ${m.what}`);
  } finally {
    writeFileSync(m.file, src);
  }
}
const restored = sh('npm run build');
const restoredHash = restored.ok ? bundleHash() : 'BUILD FAILED';
const summary = {
  ranAt: new Date().toISOString(),
  baselineBundle: baseHash,
  restoredBundleMatches: restoredHash === baseHash,
  killed: records.filter((r) => r.result === 'KILLED').length,
  total: records.length,
  records,
};
mkdirSync('mutations', { recursive: true });
if (!wanted.length) writeFileSync('mutations/observed.json', JSON.stringify(summary, null, 2) + '\n');
console.log(`\n${summary.killed}/${summary.total} killed; restored bundle matches baseline: ${summary.restoredBundleMatches}`);
if (summary.killed !== summary.total || !summary.restoredBundleMatches) process.exit(1);
