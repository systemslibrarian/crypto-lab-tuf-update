import { normalUpdate } from '../tuf/scenarios';
import { LIFETIME, TIMESTAMP_EVERY } from '../tuf/repo';
import { h, note, panelIntro, verdict } from './dom';
import { checkList } from './checks';

const ROLES: [string, string, string, string, string][] = [
  ['root', 'Which keys may sign for every role, and how many must', '2 of 3', 'offline', `${LIFETIME.root} h (a year)`],
  ['targets', 'Each file’s length and SHA-256, and its version', '1 of 1', 'offline', `${LIFETIME.targets} h (90 days)`],
  ['snapshot', 'The version and hash of the targets file: one consistent view', '1 of 1', 'online here', `${LIFETIME.snapshot} h (a week)`],
  ['timestamp', 'The version and hash of the snapshot: “this is current”', '1 of 1', 'online', `${LIFETIME.timestamp} h, re-signed every ${TIMESTAMP_EVERY} h`],
];

export function renderRolesPanel(root: HTMLElement): void {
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
    h('p', {}, 'The client last updated at hour 595 and runs 1.4.1. It now fetches the current timestamp, snapshot and targets from a mirror and checks them top-down: each file must be signed by its role’s keys, newer than what it trusts, unexpired, and exactly the version and hash the file above it lists.'),
    h('div', { class: 'action-row' }, run),
    out,
    note('caveat', 'Simulated: the repository, mirror and client run in this page, with no network. The specification also has delegated targets roles and consistent snapshots, which are not modelled.'),
  );
}
