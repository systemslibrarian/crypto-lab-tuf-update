import { ATTACK_LABELS, ATTACK_NOW, CLIENT_LAST_UPDATE, attackMatrix, type AttackRow } from '../tuf/scenarios';
import type { ClientChecks, UpdateResult } from '../tuf/client';
import { h, panelIntro, threatModel, toneChip, verdict } from './dom';

const CHECKS: [keyof ClientChecks, string][] = [
  ['signatures', 'Signature thresholds for every role'],
  ['rollback', 'Version checks against what the client trusts (rollback)'],
  ['expiry', 'Expiry of every file (freeze)'],
  ['consistency', 'Each file is the version and hash the file above lists (mix-and-match)'],
];

const cell = (r: UpdateResult, fooled: boolean, key: string): HTMLElement =>
  h('td', { 'data-client': key, 'data-outcome': r.outcome, 'data-fooled': String(fooled) },
    fooled ? toneChip('alarm', r.outcome === 'installed' ? `fooled — installed ${r.installed}` : `fooled — stays on ${r.installed}`, 'fooled')
      : r.outcome === 'refused' ? toneChip('ok', 'refused', 'refused') : toneChip('optimal', `installed ${r.installed}`, 'updated'),
    r.outcome === 'refused' ? h('span', { class: 'row-note' }, r.reason ?? '') : '');

export function renderSignedPanel(root: HTMLElement): void {
  const boxes = CHECKS.map(([key, label]) => {
    const input = h('input', { type: 'checkbox', id: `sg-${key}`, checked: true }) as HTMLInputElement;
    return { key, input, wrap: h('div', { class: 'check-control' }, input, h('label', { for: `sg-${key}` }, label)) };
  });
  const out = h('div', { id: 'sg-out', 'aria-live': 'polite' });
  let generation = 0;
  async function render(): Promise<void> {
    const mine = ++generation;
    out.setAttribute('aria-busy', 'true');
    const checks = Object.fromEntries(boxes.map((b) => [b.key, b.input.checked])) as unknown as ClientChecks;
    const rows: AttackRow[] = await attackMatrix(checks);
    if (mine !== generation) return;
    out.removeAttribute('aria-busy');
    const fooled = rows.filter((r) => r.attack !== 'honest' && r.tufFooled).length;
    out.replaceChildren(
      h(
        'div',
        { class: 'table-wrap', role: 'region', 'aria-label': 'Each mirror attack against both clients', tabindex: '0' },
        h(
          'table',
          { class: 'compare-table', id: 'sg-table' },
          h('caption', { class: 'sr-caption' }, 'What each mirror serves, and what each client ends with'),
          h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, 'The mirror serves'), h('th', { scope: 'col' }, 'One signed package list'), h('th', { scope: 'col' }, 'TUF client'))),
          h('tbody', {}, ...rows.map((r) => h('tr', { 'data-attack': r.attack }, h('th', { scope: 'row' }, ATTACK_LABELS[r.attack]), cell(r.index, r.indexFooled, 'index'), cell(r.tuf, r.tufFooled, 'tuf')))),
        ),
      ),
      fooled === 0
        ? verdict('pass', 'THE TUF CLIENT IS NEVER FOOLED — it installs the fix from the honest mirror and refuses every attack. The signed-list client is fooled by every replay.')
        : verdict('alarm', `THE TUF CLIENT IS FOOLED BY ${fooled} ATTACK${fooled === 1 ? '' : 'S'} — with a check switched off, a mirror holds it back or feeds it malware.`),
    );
    out.querySelector('.verdict')?.setAttribute('data-verdict', fooled === 0 ? 'tuf-holds' : 'tuf-fooled');
  }
  for (const b of boxes) b.input.addEventListener('change', () => void render());
  root.replaceChildren(
    panelIntro(
      'Signed is not enough',
      `It is hour ${ATTACK_NOW}. The fix, 1.4.2, came out at hour 600; the client last updated at hour ${CLIENT_LAST_UPDATE} and runs 1.4.1. A mirror the client downloads from wants it to stay vulnerable. It has no keys — every file it serves was signed by the repository at some time — except in the last row, where it signs a list with a key of its own.`,
      'Two clients face the same mirror. One checks a single signed package list against a pinned key, as many package managers did (Cappos et al., 2008). The other runs the TUF workflow. Switch the TUF client’s checks off to see which attack each one stops.',
    ),
    h('fieldset', { class: 'controls' }, h('legend', {}, 'The TUF client’s checks'), ...boxes.map((b) => b.wrap)),
    h('p', { class: 'help', id: 'sg-hint' }, 'Switching off the rollback checks alone changes nothing here: the old set the mirror replays expired long ago, so the expiry checks refuse it too. Switch off both to see the rollback.'),
    out,
    threatModel({
      attacker: 'A mirror, or anyone between the client and the repository.',
      access: 'Every file the repository has ever signed; a key of its own (trusted by no one).',
      trusted: 'The root of trust the client shipped with, and the repository’s keys.',
      success: 'The client ends without 1.4.2, or with a file the repository did not publish, and reports no problem.',
      notShown: 'Attacks that need a repository key: exhibit 03.',
    }),
  );
  void render();
}
