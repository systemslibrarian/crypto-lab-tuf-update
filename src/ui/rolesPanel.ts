import { interruptedUpdate, normalUpdate, type InterruptedStep } from '../tuf/scenarios';
import { LIFETIME, TIMESTAMP_EVERY } from '../tuf/repo';
import { h, note, panelIntro, verdict } from './dom';
import { checkList } from './checks';

const ROLES: [string, string, string, string, string][] = [
  ['root', 'Which keys may sign for every role, and how many must', '2 of 3', 'offline', `${LIFETIME.root} h (a year)`],
  ['targets', 'Each file’s length and SHA-256, and its version', '1 of 1', 'offline', `${LIFETIME.targets} h (90 days)`],
  ['snapshot', 'The version and hash of the targets file: one consistent view', '1 of 1', 'online here', `${LIFETIME.snapshot} h (a week)`],
  ['timestamp', 'The version and hash of the snapshot: “this is current”', '1 of 1', 'online', `${LIFETIME.timestamp} h, re-signed every ${TIMESTAMP_EVERY} h`],
];

const SVG = 'http://www.w3.org/2000/svg';
const sv = (tag: string, attrs: Record<string, string | number>, text?: string): SVGElement => {
  const el = document.createElementNS(SVG, tag);
  for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, String(v));
  if (text !== undefined) el.textContent = text;
  return el;
};

/** The four lifetimes on a logarithmic scale, from 1 hour to a year. The list under it carries the numbers. */
function lifetimeChart(): HTMLElement {
  const W = 640;
  const left = 92;
  const right = 16;
  const rowH = 30;
  const top = 8;
  const roles = ['timestamp', 'snapshot', 'targets', 'root'] as const;
  const H = top + rowH * roles.length + 34;
  const x = (hours: number): number => left + ((W - left - right) * Math.log10(hours)) / Math.log10(LIFETIME.root);
  const svg = sv('svg', { viewBox: `0 0 ${W} ${H}`, class: 'chart lifetimes', 'aria-hidden': 'true' });
  const ticks: [number, string][] = [[1, '1 hour'], [24, '1 day'], [168, '1 week'], [2160, '90 days'], [8760, '1 year']];
  for (const [t, label] of ticks) {
    svg.append(sv('line', { x1: x(t), y1: top, x2: x(t), y2: top + rowH * roles.length, class: 'guide' }));
    svg.append(sv('text', { x: x(t), y: H - 10, 'text-anchor': t === 1 ? 'start' : t === 8760 ? 'end' : 'middle', class: 'chart-label' }, label));
  }
  roles.forEach((role, i) => {
    const y = top + i * rowH;
    svg.append(sv('text', { x: left - 8, y: y + rowH / 2 + 4, 'text-anchor': 'end', class: 'chart-label' }, role));
    svg.append(sv('rect', { x: left, y: y + 6, width: Math.max(2, x(LIFETIME[role]) - left), height: rowH - 12, class: role === 'timestamp' || role === 'snapshot' ? 'bar bar-online' : 'bar bar-offline' }));
  });
  return h(
    'figure',
    { class: 'lifetime-figure', id: 'ro-lifetimes' },
    h('figcaption', {}, 'How long each signed file lives (logarithmic scale). These are this repository’s choices, not values TUF requires.'),
    svg,
    h(
      'ul',
      { class: 'plain-list lifetime-legend', role: 'list' },
      ...roles.map((role) => h('li', { 'data-role': role }, h('span', { class: `swatch ${role === 'timestamp' || role === 'snapshot' ? 'bar-online' : 'bar-offline'}`, 'aria-hidden': 'true' }), `${role}: `, h('code', {}, `${LIFETIME[role]} hours`), role === 'timestamp' || role === 'snapshot' ? ' — online key, re-signed by machine' : ' — offline key, signed by people')),
    ),
    h('p', { class: 'help' }, 'The shortest lifetime belongs to the key that must stay online: if it is stolen, the damage it can do — hold clients back — ends when the files it cannot re-sign expire.'),
  );
}

const trustedLine = (t: InterruptedStep['trusted']): string => `trusted now: timestamp v${t.timestamp}, snapshot v${t.snapshot}, targets v${t.targets}; installed ${t.installed}`;

export function renderRolesPanel(root: HTMLElement): void {
  const cutOut = h('div', { id: 'ro-cut-out', 'aria-live': 'polite' });
  const cut = h('button', { class: 'btn', type: 'button', id: 'ro-cut' }, 'Run an update that fails halfway') as HTMLButtonElement;
  cut.addEventListener('click', async () => {
    cut.disabled = true;
    try {
      const r = await interruptedUpdate();
      const step = (key: string, title: string, st: InterruptedStep): HTMLElement =>
        h('li', { class: 'step', 'data-step': key, 'data-outcome': st.result.outcome, 'data-trusted-timestamp': String(st.trusted.timestamp), 'data-installed': st.trusted.installed ?? '' },
          h('p', { class: 'step-head' }, h('strong', {}, title)),
          h('p', {}, st.result.outcome === 'refused' ? `Refused: ${st.result.reason}` : `${st.result.outcome === 'installed' ? 'Installed' : 'Kept'} photo-app ${st.result.installed}.`),
          h('p', { class: 'help' }, trustedLine(st.trusted)));
      const ok = r.corruptSnapshot.result.outcome === 'refused' && r.replay.result.outcome === 'refused' && r.corruptFile.result.outcome === 'refused' && r.retry.result.outcome === 'installed';
      cutOut.replaceChildren(
        h(
          'ol',
          { class: 'steps', id: 'ro-cut-steps' },
          step('corrupt-snapshot', '1. A new, valid timestamp arrives, but the mirror’s snapshot is corrupted', r.corruptSnapshot),
          step('replay', '2. A mirror now replays the client’s metadata from hour 595', r.replay),
          step('corrupt-file', '3. All the metadata passes, but the download is corrupted', r.corruptFile),
          step('retry', '4. Retry with the very same metadata', r.retry),
        ),
        ok
          ? verdict('pass', 'NOTHING THAT PASSED IS LOST — the new timestamp stayed trusted after step 1, so the replay in step 2 is a rollback; the metadata stayed trusted after step 3, and the retry fetches the right file although nothing has changed.')
          : verdict('fail', 'UNEXPECTED — the client did not keep what it had verified.'),
      );
      cutOut.querySelector('.verdict')?.setAttribute('data-verdict', ok ? 'kept' : 'unexpected');
    } finally {
      cut.disabled = false;
    }
  });

  const out = h('div', { id: 'ro-out', 'aria-live': 'polite' });
  const run = h('button', { class: 'btn btn-primary', type: 'button', id: 'ro-run' }, 'Update the client at hour 610') as HTMLButtonElement;
  run.addEventListener('click', async () => {
    run.disabled = true;
    try {
      const r = await normalUpdate();
      const ts = r.served.timestamp.signed;
      const snap = r.served.snapshot.signed;
      const tgt = r.served.targets.signed;
      const file = tgt.targets['photo-app.tar'];
      out.replaceChildren(
        h('h3', {}, 'What each file vouches for'),
        h(
          'ol',
          { class: 'chain', id: 'ro-chain' },
          h('li', { 'data-role': 'timestamp' }, h('strong', {}, `timestamp v${ts.version}`), ` (expires hour ${ts.expires}) lists snapshot v${ts.meta['snapshot.json'].version}, SHA-256 `, h('code', { 'data-field': 'snap-hash' }, ts.meta['snapshot.json'].hashes.sha256.slice(0, 16) + '…')),
          h('li', { 'data-role': 'snapshot' }, h('strong', {}, `snapshot v${snap.version}`), ` (expires hour ${snap.expires}) lists targets v${snap.meta['targets.json'].version}, SHA-256 `, h('code', { 'data-field': 'tgt-hash' }, snap.meta['targets.json'].hashes.sha256.slice(0, 16) + '…')),
          h('li', { 'data-role': 'targets' }, h('strong', {}, `targets v${tgt.version}`), ` (expires hour ${tgt.expires}) lists photo-app ${file.custom.version}: ${file.length} bytes, SHA-256 `, h('code', { 'data-field': 'file-hash' }, file.hashes.sha256.slice(0, 16) + '…')),
        ),
        h(
          'details',
          { class: 'disclosure', id: 'ro-files' },
          h('summary', {}, 'The four signed files, exactly as served'),
          ...([['root', r.root], ['timestamp', r.served.timestamp], ['snapshot', r.served.snapshot], ['targets', r.served.targets]] as const).map(([name, env]) =>
            h('div', {}, h('p', { class: 'help' }, `${name}.json`), h('pre', { class: 'json wrap', 'data-file': name, tabindex: '0' }, JSON.stringify(env, null, 1))),
          ),
        ),
        h('h3', {}, 'What the client checked, in the specification’s order'),
        checkList('ro-checks', r.result.rows),
        r.result.outcome === 'installed'
          ? verdict('pass', `INSTALLED — photo-app ${r.result.installed}, replacing ${r.before}, after every check above passed.`)
          : verdict('fail', `NOT INSTALLED — ${r.result.reason ?? r.result.outcome}`),
      );
      out.querySelector('.verdict')?.setAttribute('data-verdict', r.result.outcome);
    } finally {
      run.disabled = false;
    }
  });
  root.replaceChildren(
    panelIntro(
      'Four roles, four keys',
      'A software update has to answer three questions: is this file the one the publisher meant, is it the newest, and is this whole set of files consistent? One signature on a package list answers only the first. The Update Framework (TUF) splits the work among four roles, each with its own keys, and makes every signed file expire.',
      'Here a repository publishes photo-app 1.4.0, 1.4.1 and, at hour 600, 1.4.2, which fixes a hole in 1.4.1. Every signature is real ECDSA P-256 over canonical JSON, made in this browser; every hash is SHA-256. Time is counted in hours on a logical clock.',
    ),
    h(
      'div',
      { class: 'table-wrap', role: 'region', 'aria-label': 'The four roles', tabindex: '0' },
      h(
        'table',
        { class: 'compare-table', id: 'ro-table' },
        h('caption', {}, 'The roles, what each signs, and how its key is kept'),
        h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, 'Role'), h('th', { scope: 'col' }, 'Vouches for'), h('th', { scope: 'col' }, 'Signatures needed'), h('th', { scope: 'col' }, 'Key kept'), h('th', { scope: 'col' }, 'Lifetime'))),
        h('tbody', {}, ...ROLES.map(([role, what, t, kept, life]) => h('tr', { 'data-role': role }, h('th', { scope: 'row' }, role), h('td', {}, what), h('td', {}, t), h('td', {}, kept), h('td', {}, life)))),
      ),
    ),
    lifetimeChart(),
    h('p', {}, 'The client last updated at hour 595 and runs 1.4.1. It now fetches the current timestamp, snapshot and targets from a mirror and checks them top-down: each file must be signed by its role’s keys, newer than what it trusts, unexpired, and exactly the version and hash the file above it lists.'),
    h('div', { class: 'action-row' }, run),
    out,
    h('h3', { id: 'ro-cut-title' }, 'When an update fails halfway'),
    h('p', {}, 'The specification has each file become trusted — and stay trusted — the moment it passes its own checks, not when the whole update succeeds. That matters when a later step fails: what was verified is not thrown away, so an attacker cannot use the failure to wind the client back.'),
    h('div', { class: 'action-row' }, cut),
    cutOut,
    note('caveat', 'Simulated: the repository, mirror and client run in this page, with no network. The specification also has delegated targets roles and consistent snapshots, which are not modelled.'),
  );
}
