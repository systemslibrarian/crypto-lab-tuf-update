import { fastForward, rotation, type RotationRun } from '../tuf/scenarios';
import type { UpdateResult } from '../tuf/client';
import { evidenceRetired, h, note, panelIntro, verdict } from './dom';
import { checkList } from './checks';

const step = (n: number, title: string, r: UpdateResult, key: string, good: boolean): HTMLElement =>
  h(
    'li',
    { class: 'step', 'data-step': key, 'data-outcome': r.outcome, 'data-installed': r.installed ?? '' },
    h('p', { class: 'step-head' }, h('strong', {}, `${n}. ${title}`)),
    h('p', {}, r.outcome === 'refused' ? `Refused: ${r.reason}` : `${r.outcome === 'installed' ? 'Installed' : 'Kept'} photo-app ${r.installed}.`),
    h('details', { class: 'disclosure' }, h('summary', {}, 'The client’s checks'), checkList(`rt-${key}-checks`, r.rows)),
    good ? '' : h('p', { class: 'row-note' }, 'The attacker’s step.'),
  );

/** Who may sign for each role, before and after root v2. Key ids shortened; the changed row is marked in words. */
function trustTable(r: RotationRun): HTMLElement {
  const short = (ids: readonly string[]): string => ids.map((id) => `${id.slice(0, 8)}…${id === r.stolenKeyid ? ' (stolen)' : ''}`).join(', ');
  const roles = ['root', 'targets', 'snapshot', 'timestamp'] as const;
  return h(
    'div',
    { class: 'table-wrap', role: 'region', 'aria-label': 'Keys before and after the rotation', tabindex: '0' },
    h(
      'table',
      { class: 'compare-table', id: 'rt-trust' },
      h('caption', {}, `Who may sign, in root v${r.oldRoot.signed.version} and root v${r.newRoot.signed.version}`),
      h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, 'Role'), h('th', { scope: 'col' }, `Root v${r.oldRoot.signed.version}`), h('th', { scope: 'col' }, `Root v${r.newRoot.signed.version}`), h('th', { scope: 'col' }, 'Changed?'))),
      h(
        'tbody',
        {},
        ...roles.map((role) => {
          const before = r.oldRoot.signed.roles[role];
          const after = r.newRoot.signed.roles[role];
          const changed = before.keyids.join() !== after.keyids.join() || before.threshold !== after.threshold;
          return h('tr', { 'data-role': role, 'data-changed': String(changed) }, h('th', { scope: 'row' }, role), h('td', {}, h('code', { class: 'wrap' }, `${before.threshold} of ${short(before.keyids)}`)), h('td', {}, h('code', { class: 'wrap' }, `${after.threshold} of ${short(after.keyids)}`)), h('td', { class: changed ? 'key-changed' : undefined }, changed ? 'yes — new key' : 'no'));
        }),
      ),
    ),
  );
}

export function renderRotationPanel(root: HTMLElement): void {
  const recovery = h('input', { type: 'checkbox', id: 'rt-ff-recovery', checked: true }) as HTMLInputElement;
  const ffOut = h('div', { id: 'rt-ff-out', 'aria-live': 'polite' });
  let ffShown = false;
  recovery.addEventListener('change', () => {
    if (!ffShown) return;
    ffShown = false;
    ffOut.replaceChildren(evidenceRetired('The client’s rule changed, so the run above no longer matches it. Run it again.'));
  });
  const ffRun = h('button', { class: 'btn btn-primary', type: 'button', id: 'rt-ff-run' }, 'Inflate the timestamp, then rotate its key') as HTMLButtonElement;
  ffRun.addEventListener('click', async () => {
    ffRun.disabled = true;
    try {
      const r = await fastForward(recovery.checked);
      ffShown = true;
      const recovered = r.afterRotation.outcome === 'installed';
      ffOut.replaceChildren(
        h(
          'ol',
          { class: 'steps', id: 'rt-ff-steps' },
          step(1, `With the stolen timestamp key, the attacker signs timestamp version ${r.inflatedVersion.toLocaleString('en-US')}`, r.inflated, 'inflated', false),
          step(2, 'The repository keeps publishing; its honest timestamps now look like a rollback', r.stuck, 'stuck', true),
          step(3, `Root v2 rotates the timestamp key; 1.4.3 is released with timestamp v${r.honestVersion}`, r.afterRotation, 'ff-after', true),
        ),
        recovered
          ? verdict('pass', 'RECOVERED — seeing new timestamp keys, the client deleted its trusted timestamp and snapshot (§5.3.11), so the honest versions count again.')
          : verdict('alarm', `STILL STUCK — the client remembers timestamp v${r.inflatedVersion.toLocaleString('en-US')}, so every honest timestamp is refused as a rollback, even under the new key.`),
      );
      ffOut.querySelector('.verdict')?.setAttribute('data-verdict', recovered ? 'ff-recovered' : 'ff-stuck');
    } finally {
      ffRun.disabled = false;
    }
  });

  const out = h('div', { id: 'rt-out', 'aria-live': 'polite' });
  const run = h('button', { class: 'btn btn-primary', type: 'button', id: 'rt-run' }, 'Steal the targets key, then rotate it') as HTMLButtonElement;
  run.addEventListener('click', async () => {
    run.disabled = true;
    try {
      const r = await rotation();
      const ok = r.beforeRotation.outcome === 'installed' && r.rootUpdate.outcome === 'installed' && r.afterRotation.outcome === 'refused' && r.forgedRoot.outcome === 'refused';
      out.replaceChildren(
        h(
          'ol',
          { class: 'steps', id: 'rt-steps' },
          step(1, 'Before anyone notices: the stolen targets key signs a backdoored 1.4.2', r.beforeRotation, 'before', false),
          step(2, `Root v${r.newRoot.signed.version}, signed by two of the three root keys, names a new targets key; 1.4.3 is released under it`, r.rootUpdate, 'root', true),
          step(3, 'The attacker tries the stolen key again', r.afterRotation, 'after', false),
          step(4, 'The attacker forges a root of its own, signed with one root key', r.forgedRoot, 'forged-root', false),
        ),
        h('h3', {}, 'The trust that changed'),
        trustTable(r),
        ok
          ? verdict('pass', 'RECOVERED — the backdoor got in once, but after root v2 the stolen key’s signatures count for nothing, and one root key cannot sign a new root.')
          : verdict('fail', 'UNEXPECTED — the rotation did not behave as the specification requires.'),
      );
      out.querySelector('.verdict')?.setAttribute('data-verdict', ok ? 'recovered' : 'unexpected');
    } finally {
      run.disabled = false;
    }
  });
  root.replaceChildren(
    panelIntro(
      'Rotating keys through root',
      'Suppose the targets key is stolen. With the repository’s online keys (also taken, or a cooperative mirror), the attacker can ship a backdoor until the repository reacts. TUF cannot undo that install; what it offers is recovery. The repository publishes a new root, signed by a threshold of the old root keys and of its own, naming a new targets key. Clients accept root versions one at a time on exactly that rule.',
    ),
    h('div', { class: 'action-row' }, run),
    out,
    h('h3', { id: 'rt-ff-title' }, 'A stolen online key that leaves a trap'),
    h('p', {}, 'A thief with the timestamp key can do worse than freeze: it can sign a timestamp with an enormous version number. The client accepts it — the signature is valid — and from then on every honest timestamp, with its ordinary version number, looks like a rollback. Rotating the key is not enough by itself; the specification also tells the client to forget the trusted timestamp and snapshot when their keys change.'),
    h('div', { class: 'check-control' }, recovery, h('label', { for: 'rt-ff-recovery' }, 'The client deletes its trusted timestamp and snapshot when their keys rotate (§5.3.11). Uncheck it to see the trap.')),
    h('div', { class: 'action-row' }, ffRun),
    ffOut,
    note('caveat', 'The install in step 1 is real: rotation limits the damage to the time before the new root is published. Thresholds on the targets role (more than one signature) would have stopped a single stolen key outright.'),
  );
}
