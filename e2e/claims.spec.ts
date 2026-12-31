import { createHash, createPublicKey, verify } from 'node:crypto';
import { expect, test, type Page } from '@playwright/test';
import { boot } from './gate';

/**
 * The claims suite (§4.1b): what the page SAYS, re-derived here by separate code.
 * The served files are re-hashed with node:crypto over a canonical JSON written
 * here, their ECDSA signatures verified with node:crypto under the keys root
 * lists, and the attack and compromise outcomes checked against the rules of
 * the TUF specification written out in the tests.
 */
type Env = { signed: Record<string, unknown>; signatures: { keyid: string; sig: string }[] };
const canon = (v: unknown): string => {
  if (v === null || typeof v !== 'object') return JSON.stringify(v);
  if (Array.isArray(v)) return `[${v.map(canon).join(',')}]`;
  return `{${Object.keys(v as object).sort().map((k) => `${JSON.stringify(k)}:${canon((v as Record<string, unknown>)[k])}`).join(',')}}`;
};
const sha = (s: string): string => createHash('sha256').update(s, 'utf8').digest('hex');
function nodeKey(rawHex: string) {
  const raw = Buffer.from(rawHex, 'hex');
  return createPublicKey({ key: { kty: 'EC', crv: 'P-256', x: raw.subarray(1, 33).toString('base64url'), y: raw.subarray(33, 65).toString('base64url') }, format: 'jwk' });
}
function validSigs(env: Env, root: Env, role: string): number {
  const r = root.signed as { keys: Record<string, { keyval: { public: string } }>; roles: Record<string, { keyids: string[] }> };
  const seen = new Set<string>();
  for (const s of env.signatures) {
    if (!r.roles[role].keyids.includes(s.keyid) || seen.has(s.keyid)) continue;
    if (verify('sha256', Buffer.from(canon(env.signed)), { key: nodeKey(r.keys[s.keyid].keyval.public), dsaEncoding: 'ieee-p1363' }, Buffer.from(s.sig, 'hex'))) seen.add(s.keyid);
  }
  return seen.size;
}

async function openTab(page: Page, name: RegExp): Promise<void> {
  await page.getByRole('tab', { name }).click();
  await expect(page.getByRole('tab', { name })).toHaveAttribute('aria-selected', 'true');
}

test.describe('displayed claims', () => {
  test('the ordinary update: every hash in the chain recomputed, every signature verified with node:crypto, 1.4.2 installed', async ({ page }) => {
    await boot(page, 'dark');
    await page.locator('#ro-run').click();
    await expect(page.locator('#ro-out .verdict[data-verdict="installed"]')).toContainText('photo-app 1.4.2, replacing 1.4.1');
    const file = async (n: string): Promise<Env> => JSON.parse(await page.locator(`#ro-files pre[data-file="${n}"]`).textContent() ?? '{}');
    const [root, ts, snap, tgt] = await Promise.all(['root', 'timestamp', 'snapshot', 'targets'].map(file));
    // Root: two of its three root keys sign it (threshold 2).
    expect(validSigs(root, root, 'root')).toBeGreaterThanOrEqual(2);
    for (const [env, role] of [[ts, 'timestamp'], [snap, 'snapshot'], [tgt, 'targets']] as const) expect(validSigs(env, root, role), role).toBe(1);
    // The chain: each file's hash and version as the one above lists them.
    const tsMeta = (ts.signed.meta as Record<string, { version: number; hashes: { sha256: string } }>)['snapshot.json'];
    expect(sha(canon(snap))).toBe(tsMeta.hashes.sha256);
    expect(snap.signed.version).toBe(tsMeta.version);
    const snMeta = (snap.signed.meta as Record<string, { version: number; hashes: { sha256: string } }>)['targets.json'];
    expect(sha(canon(tgt))).toBe(snMeta.hashes.sha256);
    const target = (tgt.signed.targets as Record<string, { length: number; hashes: { sha256: string }; custom: { version: string } }>)['photo-app.tar'];
    expect(target.custom.version).toBe('1.4.2');
    expect(target.hashes.sha256).toBe(sha('photo-app 1.4.2\n'));
    expect(target.length).toBe(Buffer.byteLength('photo-app 1.4.2\n'));
    // Unexpired at hour 610, and what the page shows is what the files say.
    for (const env of [ts, snap, tgt]) expect(Number(env.signed.expires)).toBeGreaterThan(610);
    await expect(page.locator('#ro-chain [data-field="snap-hash"]')).toHaveText(`${tsMeta.hashes.sha256.slice(0, 16)}…`);
    // A tampered signature does not verify.
    const bad = { ...ts, signatures: [{ ...ts.signatures[0], sig: ts.signatures[0].sig.replace(/^./, (c) => (c === '0' ? '1' : '0')) }] };
    expect(validSigs(bad, root, 'timestamp')).toBe(0);
    await expect(page.locator('#ro-checks [data-check]:not([data-ok="true"])')).toHaveCount(0);
  });

  test('a keyless mirror fools the signed list and never the TUF client; each check group stops its own attack', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /Signed is not enough/);
    const fooled = async (client: string) => page.locator(`#sg-table td[data-client="${client}"][data-fooled="true"]`).evaluateAll((n) => n.map((e) => (e.closest('tr') as HTMLElement).dataset.attack));
    await expect(page.locator('#sg-out .verdict[data-verdict="tuf-holds"]')).toBeVisible();
    // The signed list accepts anything ever signed by its key: replay, rollback, mix. Not the attacker's own key.
    expect(await fooled('index')).toEqual(['freeze', 'rollback', 'mix-and-match']);
    expect(await fooled('tuf')).toEqual([]);
    await expect(page.locator('#sg-table tr[data-attack="honest"] td[data-client="tuf"]')).toHaveAttribute('data-outcome', 'installed');
    const expected: Record<string, string[]> = { signatures: ['arbitrary'], expiry: ['freeze'], consistency: ['mix-and-match'], rollback: [] };
    for (const [check, list] of Object.entries(expected)) {
      await page.locator(`#sg-${check}`).uncheck();
      await expect.poll(() => fooled('tuf'), { message: check }).toEqual(list);
      await page.locator(`#sg-${check}`).check();
    }
    // Rollback is backed up by expiry: the replayed set from hour 200 expired long ago.
    await page.locator('#sg-rollback').uncheck();
    await page.locator('#sg-expiry').uncheck();
    await expect.poll(() => fooled('tuf')).toEqual(['freeze', 'rollback']);
  });

  test('key compromise: malware needs the targets key with the online keys, or two root keys; freeze windows end at the first expiry the attacker cannot renew', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /Key compromise/);
    await expect(page.locator('#cp-out .verdict[data-verdict="computed"]')).toBeVisible({ timeout: 60_000 });
    const rows = page.locator('#cp-table tbody tr');
    const get = async (attr: string) => rows.evaluateAll((n, a) => n.map((e) => [(e as HTMLElement).dataset.keys, (e as HTMLElement).dataset[a]]), attr);
    expect((await get('malware')).filter(([, v]) => v === 'true').map(([k]) => k)).toEqual(['targets+snapshot+timestamp', 'root×2']);
    expect((await get('rollback')).filter(([, v]) => v === 'true').map(([k]) => k)).toEqual(['targets+snapshot+timestamp', 'root×2']);
    // Hour 700; the timestamp signed at 696 expires at 720, the snapshot at 696 + 168 − (refresh rule) and targets at 600 + 2160 = 2760; root at 8760.
    const freeze = Object.fromEntries(await get('freeze'));
    expect(freeze.none).toBe('20'); // replay until the trusted timestamp (expires 720) runs out
    expect(freeze.targets).toBe('20'); // the targets key alone renews nothing the client checks first
    expect(freeze['root×1']).toBe('20');
    expect(Number(freeze.timestamp)).toBeGreaterThan(20); // can renew the timestamp, until the snapshot expires
    expect(Number(freeze['timestamp+snapshot'])).toBe(2760 - 700); // until targets expires
    expect(Number(freeze['targets+snapshot+timestamp'])).toBe(8760 - 700); // until root expires
    expect(freeze['root×2']).toBe('unbounded');
  });

  test('rotation: the stolen key installs once, then stops counting; a root signed by one root key is refused', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /Rotating keys/);
    await page.locator('#rt-run').click();
    await expect(page.locator('#rt-out .verdict[data-verdict="recovered"]')).toBeVisible({ timeout: 60_000 });
    const step = (k: string) => page.locator(`#rt-steps [data-step="${k}"]`);
    await expect(step('before')).toHaveAttribute('data-outcome', 'installed');
    await expect(step('root')).toHaveAttribute('data-installed', '1.4.3');
    await expect(step('after')).toHaveAttribute('data-outcome', 'refused');
    await expect(step('after')).toContainText('0 of 1 signatures valid');
    await expect(step('forged-root')).toHaveAttribute('data-outcome', 'refused');
    await expect(step('forged-root')).toContainText('1 of 2 required signatures from the trusted root’s keys');
  });

  test('the negative claim: every check passes at hour 605, and the client still runs 1.4.1', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /The freeze window/);
    await page.locator('#fz-run').click();
    const out = page.locator('#fz-out');
    // 1. Reached.
    await expect(out.locator('.verdict[data-verdict="all-checks-passed-still-vulnerable"]')).toBeVisible();
    // 2. Every check the client enforces is green.
    const enforced = out.locator('#fz-checks [data-check]:not([data-enforced="false"])');
    expect(await enforced.count()).toBeGreaterThanOrEqual(4);
    for (const ok of await enforced.evaluateAll((n) => n.map((e) => (e as HTMLElement).dataset.ok))) expect(ok).toBe('true');
    await expect(out.locator('[data-field="runs"]')).toHaveText('1.4.1');
    // The replayed timestamp was signed at 588 and lives 24 hours.
    await expect(out.locator('[data-field="expires"]')).toHaveText(`hour ${588 + 24}`);
    // 3. The limitation is stated, visibly.
    const claim = out.locator('.negative-claim[data-claim="negative"]');
    await expect(claim).toBeVisible();
    await expect(claim).toContainText('A TUF client cannot know that a newer release exists until the timestamp it trusts expires.');
    // The window's edges: 611 still frozen, 612 refused.
    for (const [hour, v] of [['611', 'all-checks-passed-still-vulnerable'], ['612', 'expired']]) {
      await page.locator('#fz-hour').fill(hour);
      await page.locator('#fz-run').click();
      await expect(out.locator(`.verdict[data-verdict="${v}"]`)).toBeVisible();
    }
  });
});
