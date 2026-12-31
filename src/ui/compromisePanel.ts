import { KEY_SET_LABELS, compromiseMatrix } from '../tuf/scenarios';
import { h, note, panelIntro, toneChip, verdict } from './dom';

export function renderCompromisePanel(root: HTMLElement): void {
  const out = h('div', { id: 'cp-out', 'aria-live': 'polite', 'aria-busy': 'true' }, h('p', { class: 'help' }, 'Signing the attacker’s files for each set of stolen keys…'));
  root.replaceChildren(
    panelIntro(
      'Key compromise',
      'What if the attacker steals keys? For each set of stolen keys it does the most it can: it re-signs what those keys allow — a backdoored release, a rollback to 1.4.1, or the same content with fresh versions and expiry dates to freeze the client — and replays the rest. Root keys are tried first: with them it publishes a new root naming its own keys for every role.',
      'Each row is the TUF client’s answer, at hour 700, to the files the attacker signed. The freeze window is measured, not estimated: the client is run one hour before and at the first expiry among the files the attacker cannot re-sign.',
    ),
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
}
