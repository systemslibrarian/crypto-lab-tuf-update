import { KEY_SET_LABELS, compromiseFor, compromiseMatrix, effective, type Stolen } from '../tuf/scenarios';
import { control, h, note, panelIntro, select, selectWrap, toneChip, verdict } from './dom';

function describeStolen(st: Stolen): string {
  const parts: string[] = (['timestamp', 'snapshot', 'targets'] as const).filter((r) => st[r]);
  if (st.root) parts.push(`${st.root} of the 3 root keys`);
  return parts.length === 0 ? 'no keys' : parts.join(', ');
}

export function renderCompromisePanel(root: HTMLElement): void {
  const out = h('div', { id: 'cp-out', 'aria-live': 'polite', 'aria-busy': 'true' }, h('p', { class: 'help' }, 'Signing the attacker’s files for each set of stolen keys…'));
  const boxes = (['timestamp', 'snapshot', 'targets'] as const).map((role) => {
    const input = h('input', { type: 'checkbox', id: `cp-${role}`, checked: role === 'timestamp' }) as HTMLInputElement;
    return { role, input, wrap: h('div', { class: 'check-control' }, input, h('label', { for: `cp-${role}` }, `The ${role} key${role === 'targets' ? ' (offline)' : ' (online)'}`)) };
  });
  const rootSel = select('cp-root', [['0', 'None'], ['1', 'One'], ['2', 'Two']], '0');
  const pickOut = h('div', { id: 'cp-pick-out', 'aria-live': 'polite' });
  let generation = 0;
  async function pick(): Promise<void> {
    const mine = ++generation;
    const st: Stolen = { timestamp: boxes[0].input.checked, snapshot: boxes[1].input.checked, targets: boxes[2].input.checked, root: Number(rootSel.value) as 0 | 1 | 2 };
    pickOut.setAttribute('aria-busy', 'true');
    const r = await compromiseFor(st);
    if (mine !== generation) return;
    pickOut.removeAttribute('aria-busy');
    const eff = effective(st);
    const wasted = (['snapshot', 'targets'] as const).filter((role) => st[role] && !eff[role] && st.root < 2);
    const prop = (key: string, label: string, holds: boolean, detail: string): HTMLElement =>
      h('li', { 'data-property': key, 'data-holds': String(holds) }, holds ? toneChip('ok', 'still protected', 'holds') : toneChip('alarm', 'lost', 'lost'), h('span', {}, h('strong', {}, label), ` — ${detail}`));
    pickOut.replaceChildren(
      h('p', {}, `Stolen: ${describeStolen(st)}.`),
      h(
        'ul',
        { class: 'property-list', id: 'cp-properties', role: 'list' },
        prop('malware', 'No arbitrary software', !r.malware, r.malware ? 'the client installs the attacker’s backdoor' : `the backdoor is refused: ${r.malwareReason ?? ''}`),
        prop('rollback', 'No rollback to 1.4.1', !r.rollback, r.rollback ? 'the client reinstalls the vulnerable release' : 'the old release is refused'),
        prop('freeze', 'A bounded freeze', Number.isFinite(r.freezeHours), Number.isFinite(r.freezeHours) ? `the client can be held on old metadata for ${r.freezeHours} hours, then refuses` : 'the attacker can renew everything, root included'),
      ),
      wasted.length ? h('p', { class: 'help', id: 'cp-wasted' }, `The ${wasted.join(' and ')} key${wasted.length > 1 ? 's add' : ' adds'} nothing here: each file is pinned by the hash in the file above it, so re-signing it needs the key above it as well.`) : '',
    );
  }
  for (const b of boxes) b.input.addEventListener('change', () => void pick());
  rootSel.addEventListener('change', () => void pick());
  root.replaceChildren(
    panelIntro(
      'Key compromise',
      'What if the attacker steals keys? For each set of stolen keys it does the most it can: it re-signs what those keys allow — a backdoored release, a rollback to 1.4.1, or the same content with fresh versions and expiry dates to freeze the client — and replays the rest. Root keys are tried first: with them it publishes a new root naming its own keys for every role.',
      'Each row is the TUF client’s answer, at hour 700, to the files the attacker signed. The freeze window is measured, not estimated: the client is run one hour before and at the first expiry among the files the attacker cannot re-sign.',
    ),
    h('h3', {}, 'Choose the stolen keys'),
    h('fieldset', { class: 'controls' }, h('legend', {}, 'Keys the attacker holds'), ...boxes.map((b) => b.wrap), control('cp-root', 'Root keys (2 of 3 sign a root)', selectWrap(rootSel))),
    pickOut,
    h('p', { class: 'help' }, '“Still protected” is about these three properties in this repository’s model, with its thresholds and lifetimes; it is not a promise against every harm.'),
    h('h3', {}, 'Seven key sets side by side'),
    out,
    note('info', 'Why the split matters: the keys that must stay online to sign every few hours (timestamp, and here snapshot) can at worst hold clients back — for no longer than the offline-signed files they cannot renew. Installing software needs the targets key, and replacing keys needs a threshold of root keys.'),
  );
  void compromiseMatrix().then((rows) => {
    out.removeAttribute('aria-busy');
    const worst = rows.filter((r) => r.malware).map((r) => r.keys);
    out.replaceChildren(
      h(
        'div',
        { class: 'table-wrap', role: 'region', 'aria-label': 'What each set of stolen keys allows', tabindex: '0' },
        h(
          'table',
          { class: 'compare-table', id: 'cp-table' },
          h('caption', { class: 'sr-caption' }, 'For each set of stolen keys: malware, rollback, and how long the client can be frozen'),
          h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, 'Keys stolen'), h('th', { scope: 'col' }, 'Install a backdoor?'), h('th', { scope: 'col' }, 'Roll back to 1.4.1?'), h('th', { scope: 'col' }, 'Freeze the client for'))),
          h(
            'tbody',
            {},
            ...rows.map((r) =>
              h(
                'tr',
                { 'data-keys': r.keys, 'data-malware': String(r.malware), 'data-rollback': String(r.rollback), 'data-freeze': Number.isFinite(r.freezeHours) ? String(r.freezeHours) : 'unbounded' },
                h('th', { scope: 'row' }, KEY_SET_LABELS[r.keys]),
                h('td', {}, r.malware ? toneChip('alarm', 'yes', 'malware') : toneChip('ok', 'no', 'no-malware'), !r.malware && r.malwareReason ? h('span', { class: 'row-note' }, r.malwareReason) : ''),
                h('td', {}, r.rollback ? toneChip('alarm', 'yes', 'rollback') : toneChip('ok', 'no', 'no-rollback')),
                h('td', {}, Number.isFinite(r.freezeHours) ? `${r.freezeHours} hours` : toneChip('alarm', 'indefinitely', 'unbounded')),
              ),
            ),
          ),
        ),
      ),
      verdict('alarm', `MALWARE NEEDS THE TARGETS KEY WITH THE ONLINE KEYS, OR TWO ROOT KEYS — only ${worst.length} of ${rows.length} key sets install a backdoor: ${worst.map((k) => KEY_SET_LABELS[k].toLowerCase()).join('; ')}.`),
    );
    out.querySelector('.verdict')?.setAttribute('data-verdict', 'computed');
  });
  void pick();
}
